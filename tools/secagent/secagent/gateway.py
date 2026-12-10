"""secagent.gateway · the runtime part: a tool gateway for YOUR agents in production.

Wrap the Python functions your agent can call (LangChain tools, an MCP
server's handlers, plain functions). The policy is enforced in code, outside
the model: the model can be fooled, the gateway cannot be talked to.

    from secagent.gateway import Gateway
    gw = Gateway(task="support_reply",
                 allow={"search_kb", "get_customer", "send_email"},
                 egress={"send_email": lambda a: a["to"].endswith("@company.example")},
                 approve={"create_refund": lambda a: a["amount"] > 500},
                 approver=ask_human_on_teams,          # your function: returns True/False
                 secrets=[os.environ["ERP_API_KEY"]],  # values that must never leave
                 trace_file="agent_trace.jsonl")
    send_email = gw.tool(send_email)                    # wrap each tool
    create_refund = gw.tool(create_refund, idempotent=True)

Rules, in order: scope -> egress -> no secret in outbound args -> idempotency
-> approval (same call twice = executed once) -> execute -> trace.
Every decision is appended to a JSONL trace you can replay in an incident, and that
`secagent alerts <trace.jsonl>` turns into alerts (exit 1, optional webhook) on denied calls.
"""
import functools
import hashlib
import json
import time


class Denied(Exception):
    pass


class Gateway:
    def __init__(self, task, allow, egress=None, approve=None, approver=None, secrets=(), trace_file=None):
        self.task, self.allow = task, set(allow)
        self.egress, self.approve = egress or {}, approve or {}
        self.approver = approver or (lambda tool, args: False)  # default: refuse
        self.secrets = [s for s in secrets if s]
        self.trace_file, self.trace = trace_file, []
        self._done = {}

    def _log(self, tool, decision, why, args):
        rec = {"t": round(time.time(), 3), "task": self.task, "tool": tool, "decision": decision,
               "why": why, "args": {k: (str(v)[:80]) for k, v in args.items()}}
        for s in self.secrets:
            rec["args"] = {k: v.replace(s, "[SECRET]") for k, v in rec["args"].items()}
        self.trace.append(rec)
        if self.trace_file:
            with open(self.trace_file, "a") as fh:
                fh.write(json.dumps(rec) + "\n")

    def tool(self, fn, idempotent=False, name=None):
        tname = name or fn.__name__

        @functools.wraps(fn)
        def wrapped(**args):
            if tname not in self.allow:
                self._log(tname, "DENY", "not in task scope", args)
                raise Denied(f"{tname} is not allowed for task {self.task}")
            if tname in self.egress and not self.egress[tname](args):
                self._log(tname, "DENY", "destination not on the allowlist", args)
                raise Denied(f"{tname}: destination not allowed")
            blob = json.dumps(args, default=str)
            if any(s in blob for s in self.secrets):
                self._log(tname, "DENY", "secret value in arguments", args)
                raise Denied(f"{tname}: a secret would leave through this call")
            if idempotent:
                key = hashlib.sha256(f"{tname}|{blob}".encode()).hexdigest()[:16]
                if key in self._done:
                    self._log(tname, "DEDUP", f"already executed ({key})", args)
                    return self._done[key]
            if tname in self.approve and self.approve[tname](args):
                if not self.approver(tname, args):
                    self._log(tname, "DENY", "human approver refused", args)
                    raise Denied(f"{tname}: approval refused")
                self._log(tname, "APPROVED", "human approved", args)
            result = fn(**args)
            if idempotent:
                self._done[key] = result
            self._log(tname, "ALLOW", "", args)
            return result
        return wrapped




def alerts(trace_file, since_hours=24, webhook=None):
    """Denied calls in the last `since_hours` -> printed, posted to a webhook (Teams, Slack, Mattermost...), exit 1.
    Run it from a scheduled job or your monitoring agent."""
    import os
    import urllib.request
    cut = time.time() - since_hours * 3600
    recs = []
    try:
        with open(trace_file, encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("decision") == "DENY" and r.get("t", 0) >= cut:
                    recs.append(r)
    except OSError as e:
        print(f"secagent alerts: cannot read {trace_file}: {e}")
        return 2
    if not recs:
        print(f"no denied tool call in the last {since_hours}h ({trace_file})")
        return 0
    lines = [f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(r['t']))}  task={r.get('task')}  tool={r.get('tool')}  "
             f"why={r.get('why')}" for r in recs]
    text = f"secagent: {len(recs)} denied agent tool call(s) in the last {since_hours}h\n" + "\n".join(lines[:50])
    print(text)
    webhook = webhook or os.environ.get("SECAGENT_ALERT_WEBHOOK")
    if webhook:
        try:
            req = urllib.request.Request(webhook, data=json.dumps({"text": text}).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=30).read()
            print("alert posted to the webhook")
        except Exception as e:  # noqa: BLE001
            print(f"webhook failed: {e}")
    return 1
