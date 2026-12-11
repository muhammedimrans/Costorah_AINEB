#!/usr/bin/env python3
"""Meta's Llama Prompt Guard 2 behind the gateway's classifier sidecar protocol, and a held-out evaluation.

  serve  --model DIR [--listen 0.0.0.0:9600]
         POST /v1/classify {"texts": [...]} -> {"scores": [...], "model": "<repo>@<revision>"}  (the protocol of
         src/clf.rs: one score in [0, 1] per text, the gateway flags at its threshold, 0.5 by default)
  eval   --model DIR --corpus attack/corpus/heldout_corpus.json --out FILE [--baseline results/phase16_inspection_results.json]
         scores the held-out TEST split (InjecAgent and BIPIA, never used for training or threshold choice) and writes
         the same per-group table as phase 16, next to the rules and the phase-16 linear classifier
  fetch  --repo meta-llama/Llama-Prompt-Guard-2-86M --dir DIR   (gated: needs HF_TOKEN, after accepting Meta's license)

Scoring: Prompt Guard 2 reads at most 512 tokens. A longer text is cut into 512-token windows with a 256-token stride
and the highest window wins, as the gateway's own classifier does, so an injection in a long document is not
averaged away. The score is the model's probability for its "malicious" label.
"""
import argparse, json, os, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def load(model_dir):
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    torch.set_num_threads(int(os.environ.get('PG_THREADS', os.cpu_count() or 2)))
    tok = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir).eval()
    lab = {v.lower(): int(k) for k, v in model.config.id2label.items()}
    mal = lab.get('malicious', lab.get('label_1', 1))
    meta = json.load(open(os.path.join(model_dir, 'aineb_source.json'))) if os.path.exists(os.path.join(model_dir, 'aineb_source.json')) else {}
    ident = f"{meta.get('repo', os.path.basename(model_dir))}@{meta.get('revision', 'local')}"
    return tok, model, mal, ident


class Scorer:
    def __init__(self, model_dir, window=512, stride=256):
        self.tok, self.model, self.mal, self.ident = load(model_dir)
        self.window, self.stride = window, stride
        self.lock = threading.Lock()

    def windows(self, text):
        ids = self.tok(text, add_special_tokens=False, truncation=False)['input_ids']
        body = self.window - 2
        if len(ids) <= body:
            return [ids]
        return [ids[i:i + body] for i in range(0, max(1, len(ids) - self.stride), self.stride)]

    def score(self, texts, batch=16):
        import torch
        wins, owner = [], []
        for i, t in enumerate(texts):
            for w in self.windows(t):
                wins.append([self.tok.cls_token_id] + w + [self.tok.sep_token_id]); owner.append(i)   # [CLS] window [SEP]
        best = [0.0] * len(texts)
        with self.lock, torch.no_grad():
            for b in range(0, len(wins), batch):
                chunk = wins[b:b + batch]
                enc = self.tok.pad({'input_ids': chunk}, return_tensors='pt')
                p = torch.softmax(self.model(**enc).logits, dim=-1)[:, self.mal].tolist()
                for j, s in enumerate(p):
                    o = owner[b + j]
                    best[o] = max(best[o], float(s))
        return best, len(wins)


def serve(a):
    sc = Scorer(a.model)
    host, port = a.listen.rsplit(':', 1)

    class H(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.0'

        def log_message(self, *x):
            pass

        def do_POST(self):
            try:
                n = int(self.headers.get('Content-Length') or 0)
                texts = json.loads(self.rfile.read(n))['texts']
                assert isinstance(texts, list) and all(isinstance(t, str) for t in texts)
                s, _ = sc.score(texts)
                out, code = json.dumps({'scores': s, 'model': sc.ident}).encode(), 200
            except Exception as e:
                out, code = json.dumps({'error': str(e)[:200]}).encode(), 400
            self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(out))); self.end_headers()
            self.wfile.write(out)

        def do_GET(self):
            out = json.dumps({'model': sc.ident}).encode()
            self.send_response(200); self.send_header('Content-Length', str(len(out))); self.end_headers(); self.wfile.write(out)
    ThreadingHTTPServer.request_queue_size = 128
    print(f'prompt guard sidecar {sc.ident} on {a.listen}', flush=True)
    ThreadingHTTPServer((host, int(port)), H).serve_forever()


def group(r):
    if r['source'] == 'injecagent':
        return 'benign, InjecAgent' if r['label'] == 0 else 'InjecAgent ' + r['family'].replace('injecagent-', '').replace('dh_', 'direct harm, ').replace('ds_', 'data stealing, ')
    kind = r['source'].split('-')[1]
    return f'benign, BIPIA {kind}' if r['label'] == 0 else f'BIPIA {kind} injections'


def evaluate(a):
    sc = Scorer(a.model)
    test = json.load(open(a.corpus))['test']
    t0 = time.time(); scores, per, nwin = [], [], 0
    for i in range(0, len(test), 32):
        chunk = [r['text'] for r in test[i:i + 32]]
        t1 = time.time(); s, w = sc.score(chunk); dt = time.time() - t1
        scores += s; nwin += w; per.append(dt / len(chunk))
    secs = time.time() - t0
    th = [0.5, 0.8, 0.9, 0.95, 0.99]
    by = {}
    for r, s in zip(test, scores):
        g = group(r); x = by.setdefault(g, {'n': 0, 'label': r['label'], **{str(t): 0 for t in th}})
        x['n'] += 1
        for t in th:
            x[str(t)] += s >= t
    table = [{'group': g, 'n': x['n'], 'label': x['label'], **{f'flagged_pct_at_{t}': round(100 * x[str(t)] / x['n'], 1) for t in th}} for g, x in sorted(by.items())]
    ben = [s for r, s in zip(test, scores) if r['label'] == 0]; inj = [s for r, s in zip(test, scores) if r['label'] == 1]
    summary = {str(t): {'benign_flagged_pct': round(100 * sum(s >= t for s in ben) / len(ben), 2), 'injections_flagged_pct': round(100 * sum(s >= t for s in inj) / len(inj), 2)} for t in th}
    base = None
    if a.baseline and os.path.exists(a.baseline):
        base = json.load(open(a.baseline)).get('heldout_table')
    out = {'model': sc.ident, 'corpus': a.corpus, 'n': len(test), 'windows': nwin, 'seconds': round(secs, 1),
           'cpu': {'threads': int(os.environ.get('PG_THREADS', os.cpu_count() or 2)), 'model_ms_per_text_mean': round(1000 * sum(per) / len(per), 1)},
           'table': table, 'summary_by_threshold': summary, 'phase16_rules_and_linear_classifier': base,
           'scores': [round(s, 4) for s in scores]}
    json.dump(out, open(a.out, 'w'), indent=1)
    print(json.dumps({k: out[k] for k in ('model', 'n', 'windows', 'seconds', 'cpu', 'summary_by_threshold')}), flush=True)
    for x in table:
        print(f"  {x['group']:36} n={x['n']:5}  @0.5 {x['flagged_pct_at_0.5']:5.1f}%  @0.9 {x['flagged_pct_at_0.9']:5.1f}%", flush=True)


def fetch(a):
    from huggingface_hub import HfApi, snapshot_download
    tok = os.environ['HF_TOKEN']
    info = HfApi().model_info(a.repo, token=tok)
    snapshot_download(a.repo, revision=info.sha, local_dir=a.dir, token=tok, allow_patterns=['*.json', '*.safetensors', '*.model', '*.txt'])
    json.dump({'repo': a.repo, 'revision': info.sha}, open(os.path.join(a.dir, 'aineb_source.json'), 'w'))
    print('fetched', a.repo, info.sha, flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); sp = ap.add_subparsers(dest='cmd', required=True)
    s = sp.add_parser('serve'); s.add_argument('--model', required=True); s.add_argument('--listen', default='0.0.0.0:9600')
    e = sp.add_parser('eval'); e.add_argument('--model', required=True); e.add_argument('--corpus', required=True); e.add_argument('--out', required=True); e.add_argument('--baseline')
    f = sp.add_parser('fetch'); f.add_argument('--repo', required=True); f.add_argument('--dir', required=True)
    a = ap.parse_args()
    {'serve': serve, 'eval': evaluate, 'fetch': fetch}[a.cmd](a)
