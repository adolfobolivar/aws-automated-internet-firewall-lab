"""Shared helpers: AWS session, lab state, waiting, SSM commands, log queries.

Credentials come from the standard AWS chain. Set AWS_PROFILE (and optionally
AWS_SHARED_CREDENTIALS_FILE) before running. Nothing account-specific is stored
in this repository; runtime state lives in raw-output/ (git-ignored).
"""
import json
import os
import time
from datetime import datetime, timezone

import boto3

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "raw-output")
STATE_FILE = os.path.join(RAW, "state.json")
LAB = "nfwlab"
REGION = os.environ.get("AWS_REGION", "us-east-1")

os.makedirs(RAW, exist_ok=True)
session = boto3.Session(region_name=REGION)


def client(name):
    return session.client(name)


ec2 = client("ec2")
nfw = client("network-firewall")
nsm = client("network-security-manager")
logs = client("logs")
ssm = client("ssm")
iam = client("iam")
ecs = client("ecs")
cw = client("cloudwatch")


def now():
    return datetime.now(timezone.utc)


def ts():
    return now().strftime("%H:%M:%S")


def log(*a):
    print(f"[{ts()}]", *a, flush=True)


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {}


def save_state(st):
    with open(STATE_FILE, "w") as f:
        json.dump(st, f, indent=1, default=str)


def tags(rtype, name, extra=None):
    t = [{"Key": "Name", "Value": name}, {"Key": "lab", "Value": LAB}]
    for k, v in (extra or {}).items():
        t.append({"Key": k, "Value": v})
    return [{"ResourceType": rtype, "Tags": t}]


def wait_until(fn, timeout=1800, every=15, desc="condition"):
    start = time.time()
    while True:
        r = fn()
        if r:
            return r, time.time() - start
        if time.time() - start > timeout:
            raise TimeoutError(f"timed out waiting for {desc}")
        time.sleep(every)


# Bash helpers loaded on every lab instance before a test command.
#   h URL [curl args]  -> "<http status> URL"; 000 means no connection
#   u HOST PORT [BYTES] -> UDP echo probe
#   sshp HOST          -> "Permission denied" means the SSH server was reached
HELPERS = r'''
h(){ local c; c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$@"); echo "${c:-000}  $*"; }
u(){ python3 - "$@" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
n = int(sys.argv[3]) if len(sys.argv) > 3 else 2
try:
    s.sendto(b"x" * n, (sys.argv[1], int(sys.argv[2]))); d = s.recv(65535); print("REPLY", len(d), "bytes", sys.argv[1:])
except Exception as e:
    print("NO REPLY", e, sys.argv[1:])
PY
}
sshp(){ echo "ssh $1: $(timeout 12 ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8 ec2-user@"$1" true 2>&1 | tail -1)"; }
'''


def run(instance_id, script, timeout=300):
    """Run a bash script on an instance through SSM Run Command; return stdout+stderr."""
    full = "#!/bin/bash\n" + HELPERS + "\n" + script
    cid = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName="AWS-RunShellScript",
        Parameters={"commands": [full], "executionTimeout": [str(timeout)]},
    )["Command"]["CommandId"]
    time.sleep(3)
    while True:
        try:
            r = ssm.get_command_invocation(CommandId=cid, InstanceId=instance_id)
        except ssm.exceptions.InvocationDoesNotExist:
            time.sleep(3)
            continue
        if r["Status"] not in ("Pending", "InProgress", "Delayed"):
            out = r["StandardOutputContent"]
            if r["StandardErrorContent"].strip():
                out += "\n[stderr]\n" + r["StandardErrorContent"]
            return out.strip()
        time.sleep(3)


def lq(group, query, seconds_back=3600, wait=True):
    """CloudWatch Logs Insights query; returns list of dicts."""
    end = int(time.time())
    qid = logs.start_query(
        logGroupName=group, startTime=end - seconds_back, endTime=end + 60, queryString=query
    )["queryId"]
    while True:
        r = logs.get_query_results(queryId=qid)
        if r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"):
            return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in r["results"]]
        time.sleep(2)


def save_raw(name, data):
    path = os.path.join(RAW, name)
    with open(path, "w") as f:
        if isinstance(data, str):
            f.write(data)
        else:
            json.dump(data, f, indent=1, default=str)
    return path
