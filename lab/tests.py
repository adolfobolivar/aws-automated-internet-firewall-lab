"""Test catalog runner. Usage: python tests.py <phase> [TEST_ID ...]

Each test writes raw output to raw-output/<phase>/<ID>.txt (git-ignored; it holds
account IDs and IPs). sanitize.py turns raw output into publishable results.
"""
import json
import os
import sys
import time

from common import (RAW, cw, ec2, ecs, load_state, log, logs, lq, nfw, run,
                    save_state)

st = load_state()
T = st["T_IP"]
PHASE = sys.argv[1]
OUT = os.path.join(RAW, PHASE)
os.makedirs(OUT, exist_ok=True)
A1, A2, AP, AI, B1 = (st[k] for k in ("A_I_PRIV1", "A_I_PRIV2", "A_I_PUB1", "A_I_ISO1", "B_I_PRIV1"))


def record(tid, text):
    with open(os.path.join(OUT, f"{tid}.txt"), "w") as f:
        f.write(text if isinstance(text, str) else json.dumps(text, indent=1, default=str))
    log(f"== {tid}\n{text if isinstance(text, str) else json.dumps(text, indent=1, default=str)[:3000]}")


# ------------------------------------------------------------------ ECS client
def ecs_run(script, timeout=300):
    """Run a shell script in a one-shot awsvpc ECS task in lab-a private-1; return its log."""
    r = ecs.run_task(cluster=st["ECS_CLUSTER"], taskDefinition=st["ECS_TASKDEF"], launchType="EC2",
                     networkConfiguration={"awsvpcConfiguration": {
                         "subnets": [st["A_PRIV1"]], "securityGroups": [st["A_SG"]], "assignPublicIp": "DISABLED"}},
                     overrides={"containerOverrides": [{"name": "client", "command": ["sh", "-c", script]}]})
    if r["failures"]:
        return f"RUN_TASK FAILURE: {r['failures']}"
    arn = r["tasks"][0]["taskArn"]
    tid = arn.rsplit("/", 1)[-1]
    ecs.get_waiter("tasks_stopped").wait(cluster=st["ECS_CLUSTER"], tasks=[arn],
                                         WaiterConfig={"Delay": 6, "MaxAttempts": timeout // 6})
    t = ecs.describe_tasks(cluster=st["ECS_CLUSTER"], tasks=[arn])["tasks"][0]
    ip = next((d["value"] for a in t.get("attachments", []) for d in a.get("details", [])
               if d["name"] == "privateIPv4Address"), "?")
    head = f"task={tid} ip={ip} stopped={t.get('stoppedReason')} exit={t['containers'][0].get('exitCode')} reason={t['containers'][0].get('reason')}\n"
    time.sleep(5)
    try:
        ev = logs.get_log_events(logGroupName="/nfwlab/ecs", logStreamName=f"client/client/{tid}")["events"]
        return head + "\n".join(e["message"] for e in ev)
    except Exception as e:
        return head + f"(no logs: {e})"


ECS_H = r"""h(){ c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$@"); echo "${c:-000}  $*"; }; """


# ------------------------------------------------------------------ tests
def R_basic(host=A1):
    return run(host, f"""
h https://example.com
h https://checkip.amazonaws.com
h https://www.wikipedia.org
h https://www.iana.org
h http://httpbin.org/get
h http://neverssl.com/
h https://api.github.com
h https://docs.github.com
h https://github.com
h -k https://{T}/
h http://{T}/
h http://{T}:8080/
h -H "Host: httpbin.org" http://{T}:8080/
u {T} 123
u {T} 9999
""")


def t_R(tid="R"):
    record(tid + "-a-private-1", R_basic(A1))


def t_ECS(tid="ECS"):
    out = ecs_run(ECS_H + f"""
h https://example.com; h https://www.iana.org; h http://httpbin.org/get; h http://neverssl.com/
h https://api.github.com; h -k https://{T}/; h http://{T}:8080/
""")
    record(tid, out)


def t_R8():
    record("R8", run(A1, f"sshp {T}; sshp github.com"))


def t_R10_R11():
    record("R10-R11", run(A1, f"u {T} 123 3000; ping -c 3 -W 2 {T} | tail -2; ping -c 3 -W 2 1.1.1.1 | tail -2"))


def t_R12():
    record("R12", "lab-b-private-1:\n" + run(B1, "h https://en.wikipedia.org; h https://example.com")
           + "\nlab-a-private-1:\n" + run(A1, "h https://en.wikipedia.org"))


def t_R16():
    record("R16", run(A1, f"""curl -sk --max-time 8 --resolve example.com:443:{T} https://example.com/ || echo 000
curl -s --max-time 8 -H "Host: httpbin.org" http://{T}/ || echo 000"""))


def t_N2_traffic():
    for h in (A1, A2, AP):
        run(h, "h https://example.com; h https://www.iana.org")


def t_N2():
    eni = {}
    for k in ("A_I_PRIV1", "A_I_PRIV2", "A_I_PUB1", "B_I_PRIV1", "A_I_ECS"):
        d = ec2.describe_instances(InstanceIds=[st[k]])["Reservations"][0]["Instances"][0]
        eni[d["NetworkInterfaces"][0]["NetworkInterfaceId"]] = k
    rows = lq("/nfwlab/vpcflow", 'parse @message "* * * * * * * * * * * *" as ver, eni, src, dst, sport, dport, proto, pkts, bytes, action, dir, path '
              '| filter dir = "egress" and dst not like /^10\\./ | stats count(*) as n by eni, path, dport', 3600)
    for r in rows:
        r["instance"] = eni.get(r.get("eni"), "other (endpoint/ECS task ENI)")
    record("N2", rows)


def t_N5_N6():
    record("N5-N6", run(A1, """h https://s3.us-east-1.amazonaws.com/
getent hosts www.iana.org; getent hosts example.com"""))


def t_E1():
    out = {}
    for k in ("A_I_PRIV1", "A_I_PRIV2", "B_I_PRIV1"):
        out[k] = run(st[k], "curl -s --max-time 8 https://checkip.amazonaws.com || echo 000")
    out["addresses"] = ec2.describe_addresses()["Addresses"]
    record("E1", out)


def t_N3():
    run(AP, "nohup sudo python3 -m http.server 80 >/dev/null 2>&1 &")
    time.sleep(3)
    record("N3", run(st["T_I"], f"curl -s -o /dev/null -w '%{{http_code}}\\n' --max-time 8 http://{st['A_PUB_IP']}/ || echo 000"))


def t_N4():
    record("N4", run(AI, "h https://example.com"))


def t_N7():
    eip = ec2.allocate_address(Domain="vpc", TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": [
        {"Key": "lab", "Value": "nfwlab"}, {"Key": "Name", "Value": "lab-n7"}]}])
    assoc = ec2.associate_address(AllocationId=eip["AllocationId"], InstanceId=A1)
    time.sleep(10)
    out = run(A1, "h https://www.iana.org; curl -s --max-time 8 https://checkip.amazonaws.com || echo 000")
    ec2.disassociate_address(AssociationId=assoc["AssociationId"])
    ec2.release_address(AllocationId=eip["AllocationId"])
    record("N7", f"EIP {eip['PublicIp']} attached to lab-a-private-1\n{out}")


def t_logs():
    q = {
        "O1-alert-sample": ("/nfwlab/alert", "fields @timestamp, firewall_name, availability_zone, event.event_type, event.alert.action, "
                            "event.alert.signature_id, event.alert.signature, event.src_ip, event.src_port, event.dest_ip, event.dest_port, "
                            "event.proto, event.app_proto, event.tls.sni, event.http.hostname | sort @timestamp desc | limit 40"),
        "O1-actions": ("/nfwlab/alert", "stats count(*) as n by event.alert.action, event.alert.signature_id, event.tls.sni, event.http.hostname, event.dest_port"),
        "O2-flow-sample": ("/nfwlab/flow", "fields @timestamp, firewall_name, event.src_ip, event.dest_ip, event.dest_port, event.proto, "
                           "event.app_proto, event.netflow.bytes, event.netflow.pkts, event.netflow.start, event.netflow.end | sort @timestamp desc | limit 20"),
        "O3-sources": ("/nfwlab/alert", "stats count(*) as n by event.src_ip"),
        "O4-firewalls": ("/nfwlab/alert", "stats count(*) as n by firewall_name, availability_zone"),
        "TLS-sample": ("/nfwlab/tls", "fields @timestamp, @message | sort @timestamp desc | limit 10"),
    }
    for k, (g, qs) in q.items():
        record(k, lq(g, qs, 7200))
    # one full raw record of each log type, for schema comparison
    raw = {}
    for g in ("/nfwlab/alert", "/nfwlab/flow", "/nfwlab/tls"):
        r = logs.filter_log_events(logGroupName=g, limit=3)
        raw[g] = [json.loads(e["message"]) if e["message"].startswith("{") else e["message"] for e in r["events"]]
        raw[g + " streams"] = [s["logStreamName"] for s in logs.describe_log_streams(logGroupName=g, limit=5)["logStreams"]]
    record("O1-O2-raw-records", raw)


def t_O6():
    t0 = time.time()
    run(A1, "h https://www.iana.org")
    for i in range(60):
        rows = lq("/nfwlab/alert", 'fields @timestamp, @ingestionTime, event.tls.sni | filter event.tls.sni = "www.iana.org" | sort @timestamp desc | limit 1', 900)
        if rows:
            from datetime import datetime, timezone
            ing = datetime.strptime(rows[0]["@ingestionTime"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()
            if ing > t0:
                record("O6", {"request_epoch": t0, "row": rows[0], "delay_seconds": round(ing - t0)})
                return
        time.sleep(20)
    record("O6", "no record within 20 minutes")


def t_O7():
    mets = cw.list_metrics(Namespace="AWS/NetworkFirewall")["Metrics"]
    dims = sorted({(m["MetricName"], ",".join(f"{d['Name']}={d['Value']}" for d in m["Dimensions"])) for m in mets})
    stats = {}
    for name, d in dims:
        if "FirewallName" in d:
            r = cw.get_metric_statistics(Namespace="AWS/NetworkFirewall", MetricName=name,
                                         Dimensions=[{"Name": x.split("=")[0], "Value": x.split("=")[1]} for x in d.split(",")],
                                         StartTime=time.time() - 7200, EndTime=time.time(), Period=3600, Statistics=["Sum"])
            stats[f"{name} {d}"] = sum(p["Sum"] for p in r["Datapoints"])
    record("O7", {"metrics": dims, "sums_last_2h": stats})


def igw_firewalls():
    return nfw.list_firewalls(FirewallType="IGW_FIREWALL")["Firewalls"]


def t_S3():
    out = []
    for f in igw_firewalls():
        d = nfw.describe_firewall(FirewallArn=f["FirewallArn"], FirewallType="IGW_FIREWALL")
        d.pop("ResponseMetadata", None)
        pol = {}
        try:
            pol = nfw.describe_firewall_policy_v2(FirewallPolicyV2Arn=d["Firewall"]["FirewallPolicyArn"])
            pol.pop("ResponseMetadata", None)
        except Exception as e:
            pol = {"error": str(e)}
        lg = {}
        try:
            lg = nfw.describe_logging_configuration(FirewallArn=f["FirewallArn"], FirewallType="IGW_FIREWALL")
            lg.pop("ResponseMetadata", None)
        except Exception as e:
            lg = {"error": str(e)}
        out.append({"firewall": d, "policy": pol, "logging": lg})
    record("S3", out)


def t_M2():
    out = {}
    f = igw_firewalls()[0]
    arn = f["FirewallArn"]
    d = nfw.describe_firewall(FirewallArn=arn, FirewallType="IGW_FIREWALL")
    try:
        nfw.delete_firewall(FirewallArn=arn, FirewallType="IGW_FIREWALL")
        out["delete_firewall"] = "ALLOWED (!)"
    except Exception as e:
        out["delete_firewall"] = str(e)
    try:
        nfw.update_firewall_delete_protection(FirewallArn=arn, FirewallType="IGW_FIREWALL",
                                              DeleteProtection=False, UpdateToken=d["UpdateToken"])
        out["update_delete_protection"] = "ALLOWED (!)"
    except Exception as e:
        out["update_delete_protection"] = str(e)
    try:
        nfw.update_logging_configuration(FirewallArn=arn, FirewallType="IGW_FIREWALL",
                                         LoggingConfiguration={"LogDestinationConfigs": []})
        out["update_logging_configuration(empty)"] = "ALLOWED (!)"
    except Exception as e:
        out["update_logging_configuration(empty)"] = str(e)
    try:
        nfw.update_firewall_analysis_settings(FirewallArn=arn, FirewallType="IGW_FIREWALL",
                                              EnabledAnalysisTypes=["TLS_SNI", "HTTP_HOST"], UpdateToken=d["UpdateToken"])
        out["update_firewall_analysis_settings"] = "ALLOWED"
    except Exception as e:
        out["update_firewall_analysis_settings"] = str(e)
    pol = d["Firewall"]["FirewallPolicyArn"]
    try:
        p = nfw.describe_firewall_policy_v2(FirewallPolicyV2Arn=pol)
        nfw.update_firewall_policy_v2(FirewallPolicyV2Arn=pol, UpdateToken=p["UpdateToken"],
                                      FirewallPolicy={**p["FirewallPolicy"], "FirewallDefaultAction": "ACCEPT"})
        out["update_firewall_policy_v2(ACCEPT)"] = "ALLOWED (!)"
    except Exception as e:
        out["update_firewall_policy_v2(ACCEPT)"] = str(e)
    try:
        g = nfw.describe_rule_group(RuleGroupArn=st["IPS"]["allow-domains"], Type="IPS")
        out["describe referenced rule group"] = "ok, update token present"
    except Exception as e:
        out["describe referenced rule group"] = str(e)
    record("M2", out)


def t_reports():
    out = {}
    for f in igw_firewalls():
        n = f["FirewallName"]
        out[n] = {}
        try:
            out[n]["list"] = nfw.list_analysis_reports(FirewallArn=f["FirewallArn"]).get("AnalysisReports", [])
        except Exception as e:
            out[n]["list"] = str(e)
        for t in ("TLS_SNI", "HTTP_HOST"):
            try:
                r = nfw.start_analysis_report(FirewallArn=f["FirewallArn"], AnalysisType=t)
                out[n][f"start {t}"] = r.get("AnalysisReportId")
            except Exception as e:
                out[n][f"start {t}"] = str(e)
    record("REPORT-start", out)


def t_reports_get():
    out = {}
    for f in igw_firewalls():
        n = f["FirewallName"]
        out[n] = {}
        try:
            reps = nfw.list_analysis_reports(FirewallArn=f["FirewallArn"]).get("AnalysisReports", [])
        except Exception as e:
            out[n] = str(e)
            continue
        out[n]["reports"] = reps
        for rp in reps:
            try:
                r = nfw.get_analysis_report_results(FirewallArn=f["FirewallArn"], AnalysisReportId=rp["AnalysisReportId"])
                r.pop("ResponseMetadata", None)
                out[n][rp["AnalysisReportId"]] = r
            except Exception as e:
                out[n][rp["AnalysisReportId"]] = str(e)
    record("REPORT-results", out)


def t_M8():
    import boto3
    from common import ssm
    script = ("ok(){ c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 \"$1\"); echo \"$c $1 (want allowed)\"; [ \"$c\" != 000 ]; }\n"
              "no(){ c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 \"$1\"); echo \"$c $1 (want blocked)\"; [ \"$c\" = 000 ]; }\n"
              "ok https://example.com && ok https://api.github.com && no https://www.wikipedia.org")
    cid = ssm.send_command(InstanceIds=[A1], DocumentName="AWS-RunShellScript", Parameters={"commands": [script]})["Command"]["CommandId"]
    time.sleep(25)
    r = ssm.get_command_invocation(CommandId=cid, InstanceId=A1)
    record("M8", f"Status={r['Status']}\n{r['StandardOutputContent']}")


TESTS = {k[2:]: v for k, v in globals().items() if k.startswith("t_")}
for tid in sys.argv[2:]:
    try:
        TESTS[tid]()
    except Exception as e:
        record(tid, f"TEST ERROR: {type(e).__name__}: {e}")
