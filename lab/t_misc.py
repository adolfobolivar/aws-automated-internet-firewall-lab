"""ECS container association, O8 alarms, N7 EIP bypass attempt."""
import json
import time

from common import cw, load_state, log, nfw, save_raw, save_state

st = load_state()
out = {}

# ---- ECS container association (firewall resolves running task IPs)
try:
    if "CONTAINER_ASSOC" not in st:
        r = nfw.create_container_association(
            ContainerAssociationName="lab-ecs", Type="ECS", Description="nfwlab ECS cluster",
            ContainerMonitoringConfigurations=[{"ClusterArn": st["ECS_CLUSTER"]}],
            Tags=[{"Key": "lab", "Value": "nfwlab"}])
        st["CONTAINER_ASSOC"] = r["ContainerAssociationArn"]
        save_state(st)
    time.sleep(30)
    d = nfw.describe_container_association(ContainerAssociationArn=st["CONTAINER_ASSOC"])
    d.pop("ResponseMetadata", None)
    out["container_association"] = d
    try:
        out["context_stores"] = nfw.list_context_stores().get("ContextStores")
    except Exception as e:
        out["context_stores"] = str(e)
except Exception as e:
    out["container_association"] = f"ERROR: {e}"

# ---- O8: per-firewall alarm and a fleet-wide Metrics Insights alarm
try:
    cw.put_metric_alarm(
        AlarmName="nfwlab-dropped-lab-a", Namespace="AWS/NetworkFirewall", MetricName="DroppedPackets",
        Dimensions=[{"Name": "FirewallName", "Value": st["A_VPC"]}, {"Name": "AvailabilityZone", "Value": st["AZ1"]},
                    {"Name": "Engine", "Value": "Firewall"}],
        Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=0, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="notBreaching")
    out["alarm_per_firewall"] = "created"
except Exception as e:
    out["alarm_per_firewall"] = str(e)
try:
    cw.put_metric_alarm(
        AlarmName="nfwlab-dropped-fleet", EvaluationPeriods=1, Threshold=0, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="notBreaching",
        Metrics=[{"Id": "q1", "ReturnData": True, "Period": 60, "Expression":
                  'SELECT SUM(DroppedPackets) FROM SCHEMA("AWS/NetworkFirewall", AvailabilityZone, Engine, FirewallName)'}])
    out["alarm_fleet_metrics_insights"] = "created"
except Exception as e:
    out["alarm_fleet_metrics_insights"] = str(e)

save_raw("enforce/ECS-container-association-and-O8.txt", json.dumps(out, indent=1, default=str))
log(json.dumps(out, indent=1, default=str)[:3000])
