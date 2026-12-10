// aineb-waf: the OWASP Coraza WAF with the OWASP Core Rule Set (CRS v4), as a loopback sidecar for the AINEB
// gateway. The gateway POSTs each authenticated request to /inspect and gets back whether the CRS would block it.
// Whether that verdict BLOCKS or is only LOGGED (Monitor -> Enforce staged rollout) is decided per route by the
// gateway, so one sidecar serves every route. The sidecar holds no secrets and never sees tokens: the gateway strips
// the AINEB credential headers before asking.
//
//	aineb-waf -listen 127.0.0.1:8099 [-paranoia 1] [-threshold 5] [-rules extra.conf]
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
	mio "github.com/jcchavezs/mergefs/io"
)

type inspectReq struct {
	Method   string      `json:"method"`
	URI      string      `json:"uri"`
	Protocol string      `json:"protocol"`
	Remote   string      `json:"remote"`
	Headers  [][2]string `json:"headers"`
	BodyB64  string      `json:"body_b64"`
}

type matched struct {
	ID  int    `json:"id"`
	Msg string `json:"msg"`
}

type inspectResp struct {
	Block  bool      `json:"block"`
	Status int       `json:"status"`
	RuleID int       `json:"rule_id"`
	Rules  []matched `json:"rules"`
	Micros int64     `json:"micros"`
}

var requests, blocked atomic.Int64

func main() {
	listen := flag.String("listen", "127.0.0.1:8099", "address to listen on (keep it loopback)")
	paranoia := flag.Int("paranoia", 1, "CRS paranoia level 1-4")
	threshold := flag.Int("threshold", 5, "CRS inbound anomaly score threshold")
	extra := flag.String("rules", "", "optional extra SecLang file (exclusions for false positives)")
	allowRemote := flag.Bool("allow-remote", false, "allow a non-loopback listen address")
	flag.Parse()

	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" && !*allowRemote {
		log.Fatalf("refusing to listen on %s: the WAF API has no authentication; keep it on loopback", *listen)
	}
	directives := fmt.Sprintf(`
Include @coraza.conf-recommended
Include @crs-setup.conf.example
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecAuditEngine Off
SecAction "id:900000,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=4"
Include @owasp_crs/*.conf
`, *paranoia, *paranoia, *threshold)
	if *extra != "" {
		directives += "\nInclude " + *extra + "\n"
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(mergefs.Merge(coreruleset.FS, mio.OSFS)).WithDirectives(directives))
	if err != nil {
		log.Fatalf("waf: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"engine":"coraza v3","crs":"v4","paranoia":%d,"threshold":%d,"requests":%d,"blocked":%d}`, *paranoia, *threshold, requests.Load(), blocked.Load())
	})
	mux.HandleFunc("/inspect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var in inspectReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 2<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil || in.Method == "" || in.URI == "" {
			http.Error(w, "bad inspect request", http.StatusBadRequest)
			return
		}
		body, err := base64.StdEncoding.DecodeString(in.BodyB64)
		if err != nil {
			http.Error(w, "bad body encoding", http.StatusBadRequest)
			return
		}
		start := time.Now()
		requests.Add(1)
		out := inspect(waf, &in, body)
		out.Micros = time.Since(start).Microseconds()
		if out.Block {
			blocked.Add(1)
		}
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	log.Printf("aineb-waf listening on %s (paranoia %d, threshold %d)", *listen, *paranoia, *threshold)
	log.Fatal(srv.ListenAndServe())
}

func inspect(waf coraza.WAF, in *inspectReq, body []byte) inspectResp {
	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	rhost, rport := "127.0.0.1", 0
	if h, p, err := net.SplitHostPort(in.Remote); err == nil {
		rhost = h
		rport, _ = strconv.Atoi(p)
	}
	tx.ProcessConnection(rhost, rport, "127.0.0.1", 0)
	proto := in.Protocol
	if proto == "" {
		proto = "HTTP/1.1"
	}
	tx.ProcessURI(in.URI, in.Method, proto)
	for _, h := range in.Headers {
		tx.AddRequestHeader(h[0], h[1])
	}
	it := tx.ProcessRequestHeaders()
	if it == nil {
		if _, _, err := tx.WriteRequestBody(body); err == nil {
			it, _ = tx.ProcessRequestBody()
		}
	}
	out := inspectResp{Rules: []matched{}}
	for _, m := range tx.MatchedRules() {
		if m.Message() == "" {
			continue
		}
		out.Rules = append(out.Rules, matched{ID: m.Rule().ID(), Msg: m.Message()})
	}
	if it != nil {
		out.Block = true
		out.Status = it.Status
		out.RuleID = it.RuleID
		if out.Status == 0 {
			out.Status = 403
		}
	}
	return out
}
