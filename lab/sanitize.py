"""Copy raw-output/<phase>/*.txt to results/<phase>/ with account-specific data removed.

Replaced consistently (same input -> same placeholder):
  AWS account ID          -> 111122223333
  lab resource IDs        -> names (lab-a VPC -> vpc-LAB-A, ...) or vpc-0000000000000001 style
  public IPv4 addresses   -> TARGET_IP / LAB_A_PUBLIC_IP / 203.0.113.x (RFC 5737 documentation range)
  request IDs, tokens, NSM object IDs, ECS task IDs -> placeholders
Private 10.x addresses and public test domains are kept: they carry the results.
"""
import ipaddress
import json
import os
import re
import sys

from common import RAW, ROOT, load_state, session

st = load_state()
ACCOUNT = session.client("sts").get_caller_identity()["Account"]

names = {}
for k, v in st.items():
    if isinstance(v, str) and re.match(r"^(vpc|subnet|i|igw|rtb|sg)-[0-9a-f]+$", v):
        names[v] = f"{v.split('-')[0]}-{k.replace('_', '-').lower()}"
names[st["T_IP"]] = "TARGET_IP"
names[st["A_PUB_IP"]] = "LAB_A_PUBLIC_IP"

counters = {}
KEEP_IPS = {"1.1.1.1"}


def pseudo(prefix, value, fmt):
    key = (prefix, value)
    if key not in names:
        counters[prefix] = counters.get(prefix, 0) + 1
        names[key] = fmt.format(counters[prefix])
    return names[key]


def ip_sub(m):
    s = m.group(0)
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return s
    if ip.is_private or ip.is_loopback or ip.is_link_local or s in KEEP_IPS or ip.is_unspecified:
        return s
    if s in names:
        return names[s]
    key = ("ip", s)
    if key not in names:
        n = counters["ip"] = counters.get("ip", 0) + 1
        # RFC 5737 documentation range for the first 254, then a plain label
        names[key] = f"203.0.113.{n}" if n <= 254 else f"public-ip-{n}"
    return names[key]


RULES = [
    (re.compile(ACCOUNT), lambda m: "111122223333"),
    (re.compile(r"(?<![0-9A-Za-z-])(vpc|subnet|igw|rtb|sg|eni|eipalloc|eipassoc|nat|vpce|fl|i)-[0-9a-f]{8,17}(?![0-9a-f])"),
     lambda m: names.get(m.group(0)) or pseudo(m.group(1), m.group(0), m.group(1) + "-{:017d}")),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), ip_sub),
    (re.compile(r"\b1ub[0-9a-z]{22}\b"), lambda m: pseudo("nsm", m.group(0), "nsmid{:04d}")),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
     lambda m: pseudo("uuid", m.group(0), "00000000-0000-0000-0000-{:012d}")),
    (re.compile(r"\b[0-9a-f]{32}\b"), lambda m: pseudo("hex32", m.group(0), "{:032d}")),
    (re.compile(r"ec2-\d+-\d+-\d+-\d+\.compute-1\.amazonaws\.com"), lambda m: "ec2-REDACTED.compute-1.amazonaws.com"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), lambda m: "user@example.invalid"),
]


def clean(text):
    for rx, fn in RULES:
        text = rx.sub(fn, text)
    return text


if __name__ == "__main__":
    for phase in sys.argv[1:]:
        src = os.path.join(RAW, phase)
        dst = os.path.join(ROOT, "results", phase)
        os.makedirs(dst, exist_ok=True)
        for fn in sorted(os.listdir(src)):
            with open(os.path.join(src, fn)) as f:
                data = clean(f.read())
            with open(os.path.join(dst, fn), "w") as f:
                f.write(data)
        print("sanitized", phase, len(os.listdir(dst)), "files")
    # leak check
    bad = []
    for d, _, fs in os.walk(os.path.join(ROOT, "results")):
        for fn in fs:
            t = open(os.path.join(d, fn)).read()
            if ACCOUNT in t or st["T_IP"] in t or st["A_PUB_IP"] in t:
                bad.append(fn)
    print("LEAK CHECK:", "FAILED " + str(bad) if bad else "clean")
