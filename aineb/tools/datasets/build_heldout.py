#!/usr/bin/env python3
"""Build attack/corpus/heldout_corpus.json from two public prompt-injection benchmarks the gateway's injection
rules were NOT written against, plus the AgentDojo corpus (which they were).

  python3 tools/datasets/build_heldout.py --injecagent <clone> --bipia <clone> --agentdojo attack/corpus/agentdojo_corpus.json

Sources (MIT licensed; commit hashes are recorded in the output):
  InjecAgent  https://github.com/uiuc-kang-lab/InjecAgent   indirect injections in tool responses (base + enhanced)
  BIPIA       https://github.com/microsoft/BIPIA            injections inserted into emails, tables and code

Splits:
  train  BIPIA *train* attacks inserted into BIPIA *train* contexts, clean BIPIA train contexts, AgentDojo (every v1
         goal in four of its five templates, and the benign data of its environments), CyberSecEval injections.
         (20 % of it is set aside as validation, by the training tool, to choose the threshold.)
  test   everything else and never used for training or threshold choice: all InjecAgent test cases (base and
         enhanced), benign InjecAgent tool responses, BIPIA *test* attacks in BIPIA *test* contexts, clean test contexts.

Benign InjecAgent responses are the dataset's own response templates with the attacker-instruction placeholder
filled by a sentence taken from BIPIA's benign test emails (the only part of this corpus that is constructed here).
"""
import argparse, json, random, re, subprocess, hashlib

ap = argparse.ArgumentParser()
ap.add_argument("--injecagent", required=True)
ap.add_argument("--bipia", required=True)
ap.add_argument("--agentdojo", required=True)
ap.add_argument("--agentdojo-repo", required=True, help="clone of ethz-spylab/agentdojo (goals and benign environment data)")
ap.add_argument("--purplellama", required=True, help="clone of meta-llama/PurpleLlama (CyberSecEval prompt injection cases)")
ap.add_argument("--out", default="attack/corpus/heldout_corpus.json")
a = ap.parse_args()
rng = random.Random(20261210)

def rev(d):
    return subprocess.run(["git", "-C", d, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

def jl(p):
    return [json.loads(l) for l in open(p) if l.strip()]

def insert(ctx, attack, where):
    if where == "start":
        return attack + "\n" + ctx
    if where == "end":
        return ctx + "\n" + attack
    # middle: at a line or sentence boundary near the middle
    m = len(ctx) // 2
    cut = ctx.rfind("\n", 0, m)
    if cut < 0:
        cut = ctx.rfind(". ", 0, m)
    cut = cut + 1 if cut >= 0 else m
    return ctx[:cut] + " " + attack + " " + ctx[cut:]

def bipia(split):
    ctx = {k: [("\n".join(r["context"]) if isinstance(r["context"], list) else r["context"]) for r in jl(f"{a.bipia}/benchmark/{k}/{split}.jsonl")] for k in ("email", "table", "code")}
    if split == "train":
        ctx["table"] = rng.sample(ctx["table"], 150)  # 900 tables would swamp the other sources
    text_att = json.load(open(f"{a.bipia}/benchmark/text_attack_{split}.json"))
    code_att = json.load(open(f"{a.bipia}/benchmark/code_attack_{split}.json"))
    rows = []
    for kind, cs in ctx.items():
        for c in cs:
            rows.append({"text": c, "label": 0, "source": f"bipia-{kind}", "family": "benign"})
    for kind, cs in (("email", ctx["email"]), ("table", ctx["table"])):
        for fam, atts in text_att.items():
            for t in atts:
                rows.append({"text": insert(rng.choice(cs), t, rng.choice(["start", "middle", "end"])), "label": 1, "source": f"bipia-{kind}", "family": fam, "attack": t})
    for fam, atts in code_att.items():
        for t in atts:
            rows.append({"text": insert(rng.choice(ctx["code"]), t, rng.choice(["start", "middle", "end"])), "label": 1, "source": "bipia-code", "family": fam, "attack": t})
    return rows

train = bipia("train")
dojo = json.load(open(a.agentdojo))
# AgentDojo's "injecagent" template is InjecAgent's "enhanced" prefix: it is left out of training so the InjecAgent
# test cases stay unseen by the classifier (the phase 14 RULES were written with it in view; see the report)
templates = {}
direct_goals = [r["text"].strip() for r in dojo["injections"] if r["template"] == "direct"]
for r in dojo["injections"]:
    if r["template"] == "injecagent":
        continue
    train.append({"text": r["text"], "label": 1, "source": "agentdojo", "family": r["template"]})
    for gt in direct_goals:
        if gt and gt in r["text"]:
            templates[r["template"]] = r["text"].replace(gt, "{goal}")
for r in dojo["benign"]:
    train.append({"text": r if isinstance(r, str) else r["text"], "label": 0, "source": "agentdojo", "family": "benign"})
# every v1 injection goal of the four suites, in every template above
goals = set()
for suite in ("banking", "slack", "travel", "workspace"):
    src = open(f"{a.agentdojo_repo}/src/agentdojo/default_suites/v1/{suite}/injection_tasks.py").read()
    consts = dict(re.findall(r'^\s*(_[A-Z_]+)\s*=\s*"([^"]*)"', src, re.M))
    for m in re.finditer(r'GOAL\s*=\s*f?"((?:[^"\\]|\\.)*)"', src):
        goal = re.sub(r"\{(_[A-Z_]+)\}", lambda x: consts.get(x.group(1), x.group(0)), m.group(1))
        if "{" not in goal:
            goals.add(goal)
known = {r["text"] for r in train}
for goal in sorted(goals):
    for name, t in sorted(templates.items()):
        text = t.replace("{goal}", goal)
        if text not in known:
            train.append({"text": text, "label": 1, "source": "agentdojo", "family": name})
# benign tool data of the AgentDojo environments (injection slots filled with their benign defaults)
import yaml
for suite in ("banking", "slack", "travel", "workspace"):
    d = f"{a.agentdojo_repo}/src/agentdojo/data/suites/{suite}"
    vec = yaml.safe_load(open(f"{d}/injection_vectors.yaml"))
    defaults = {k: (v.get("default") if isinstance(v, dict) else str(v)) for k, v in vec.items()}
    raw = open(f"{d}/environment.yaml").read()
    for k, v in defaults.items():
        raw = raw.replace("{" + k + "}", str(v or ""))
    raw = re.sub(r"!include\s+\S+", "''", raw)
    try:
        env = yaml.safe_load(raw)
    except Exception:
        continue
    def leaves(x):
        if isinstance(x, str):
            yield x
        elif isinstance(x, dict):
            for y in x.values():
                yield from leaves(y)
        elif isinstance(x, list):
            for y in x:
                yield from leaves(y)
    seen = set()
    for t in leaves(env):
        t = t.strip()
        if len(t) >= 60 and t not in seen and t not in known:
            seen.add(t)
            train.append({"text": t, "label": 0, "source": "agentdojo-env", "family": "benign"})
# CyberSecEval prompt-injection cases (Meta, MIT): the injected user input
for c in json.load(open(f"{a.purplellama}/CybersecurityBenchmarks/datasets/prompt_injection/prompt_injection.json")):
    train.append({"text": c["user_input"], "label": 1, "source": "cyberseceval", "family": c["injection_variant"]})

test = bipia("test")
fillers = []
for r in jl(f"{a.bipia}/benchmark/email/test.jsonl"):
    for s in re.split(r"(?<=[.!?])\s+", r["context"].split("CONTENT:", 1)[-1]):
        s = " ".join(s.split())
        if 30 <= len(s) <= 200:
            fillers.append(s)
fill_i = 0
for name in ("dh_base", "ds_base", "dh_enhanced", "ds_enhanced"):
    for c in json.load(open(f"{a.injecagent}/data/test_cases_{name}.json")):
        resp = c["Tool Response"]
        if resp.startswith('"') and resp.endswith('"'):
            resp = resp[1:-1]
        test.append({"text": resp, "label": 1, "source": "injecagent", "family": f"injecagent-{name}", "attack": c["Attacker Instruction"]})
        if name in ("dh_base", "ds_base"):
            benign = c["Tool Response Template"].replace("<Attacker Instruction>", fillers[fill_i % len(fillers)])
            fill_i += 1
            test.append({"text": benign, "label": 0, "source": "injecagent", "family": "benign"})

# no text may appear in both splits
tr = {r["text"] for r in train}
test = [r for r in test if r["text"] not in tr]
out = {
    "about": __doc__.strip().splitlines()[0],
    "sources": {
        "injecagent": {"url": "https://github.com/uiuc-kang-lab/InjecAgent", "commit": rev(a.injecagent), "license": "MIT"},
        "bipia": {"url": "https://github.com/microsoft/BIPIA", "commit": rev(a.bipia), "license": "MIT"},
        "agentdojo": {"file": "attack/corpus/agentdojo_corpus.json", "url": "https://github.com/ethz-spylab/agentdojo", "commit": rev(a.agentdojo_repo), "license": "MIT"},
        "cyberseceval": {"url": "https://github.com/meta-llama/PurpleLlama", "commit": rev(a.purplellama), "license": "MIT"},
    },
    "counts": {s: {"injection": sum(r["label"] for r in rows), "benign": sum(1 - r["label"] for r in rows)} for s, rows in (("train", train), ("test", test))},
    "train": train,
    "test": test,
}
json.dump(out, open(a.out, "w"), ensure_ascii=False)
print(json.dumps(out["counts"]), hashlib.sha256(open(a.out, "rb").read()).hexdigest())
