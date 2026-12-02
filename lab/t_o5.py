"""O5 - S3 as a log destination (FLOW logs -> S3, ALERT/TLS stay in CloudWatch)."""
import json, time
from common import LAB, client, load_state, log, nsm, run, save_raw, save_state
s3 = client("s3"); st = load_state()
acct = client("sts").get_caller_identity()["Account"]
bucket = st.get("BUCKET") or f"{LAB}-logs-{acct}"
if "BUCKET" not in st:
    s3.create_bucket(Bucket=bucket)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "lab", "Value": LAB}]})
    st["BUCKET"] = bucket; save_state(st)
cfg = {"LogDestinationConfigs": [
    {"LogType": "ALERT", "LogDestinationType": "CloudWatchLogs", "LogDestination": {"logGroup": "/nfwlab/alert"}},
    {"LogType": "TLS", "LogDestinationType": "CloudWatchLogs", "LogDestination": {"logGroup": "/nfwlab/tls"}},
    {"LogType": "FLOW", "LogDestinationType": "S3", "LogDestination": {"bucketName": bucket, "prefix": "nfw"}}]}
out = {}
try:
    r = nsm.get_rule(ruleIdentifier=st["NSM"]["lab-logging"])
    nsm.update_rule(ruleIdentifier=st["NSM"]["lab-logging"], updateToken=r["updateToken"], isPublished=True,
                    configuration={"LoggingConfiguration": cfg})
    out["update"] = "accepted"
    for i in range(16):
        time.sleep(60)
        run(st["A_I_PRIV1"], "h https://example.com; h https://www.iana.org")
        objs = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if objs:
            out["first_objects_after_minutes"] = i + 1
            out["keys"] = [o["Key"] for o in objs[:5]]
            body = s3.get_object(Bucket=bucket, Key=objs[0]["Key"])["Body"].read()
            import gzip
            txt = gzip.decompress(body).decode() if objs[0]["Key"].endswith(".gz") else body.decode()
            out["sample_record"] = json.loads(txt.splitlines()[0])
            break
    else:
        out["result"] = "no objects after 16 minutes"
    out["bucket_policy"] = s3.get_bucket_policy(Bucket=bucket)["Policy"] if out.get("keys") else "n/a"
except Exception as e:
    out["error"] = str(e)
save_raw("enforce/O5-s3.txt", json.dumps(out, indent=1, default=str))
log(json.dumps(out, indent=1, default=str)[:3000])
