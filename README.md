# AWS Network Firewall: Automated Internet Firewall (preview), hands-on test

This repo records a hands-on test of the **Automated Internet Firewall** mode of AWS Network Firewall, which AWS announced in public preview in November 2026. In this mode the firewall sits inline at a VPC's internet gateway, is managed only through **AWS Network Security Manager (NSM)**, and has its own NAT.

The question was whether it can replace a centralized, default-deny egress firewall that filters outbound traffic by domain name. The test covered:

- the firewall's built-in NAT, and how it works next to an existing **NAT gateway**
- traffic from **EC2 instances and Amazon ECS tasks** (awsvpc mode, on an ECS container instance)
- the **logs, metrics and reports** the firewall produces

Everything was driven from the API (boto3), with no console clicks, in one account in `us-east-1` on 2026-12-02. All the scripts are in [`lab/`](lab/). Sanitized raw output is in [`results/`](results/): the account ID, public IPs, resource IDs and tokens are replaced with placeholders.

> Preview software. The behavior recorded here is what we saw on one day and may change before general availability.

## Summary

| Area | Verdict | One-line result |
|---|---|---|
| Deploy entirely from code (NSM API) | ✅ | Rules, policy, scopes and deployment all created via `network-security-manager` API; [rule format had to be discovered](#nsm-rule-format-undocumented) |
| Provisioning time | ✅ | Firewalls `READY` in **9 min**, NSM `IN_SYNC` in **10.5 min** |
| Domain allowlist (TLS SNI + HTTP Host) | ✅ | Works with next-gen `FIREWALL` rule groups; unlisted domains and raw-IP traffic dropped |
| Classic `STATEFUL` rule groups | ❌ | Refused by NSM: only `FIREWALL` (next-gen) and `IPS` rule groups can be attached |
| Default action "drop established" | ❌ | Not available. `DROP` + IPS `pass` rules **blocks everything** (handshake is dropped) |
| Source-scoped allowlist (per-group `HOME_NET`) | ❌ / ✅ workaround | `HOME_NET` on a domain-list group is ignored; explicit `SourceIPs` in `FirewallRules` works |
| Wildcard `.github.com` | ✅ (documented) | Matches subdomains **and the apex** `github.com`, as the next-gen docs state; classic Network Firewall does not match the apex |
| SSH by protocol detection | ❌ | `SSH` + `SSH_REQUEST_BANNER_DONE` accept rule never let SSH through |
| UDP port rule (123 allowed, 9999 not) | ✅ | |
| ICMP / IP fragments | ✅ dropped | No fragment setting exists; fragmented UDP dropped even in Monitor mode |
| Built-in NAT / egress IPs | ✅ | One service-managed EIP per VPC per AZ (`ServiceManaged=igw-firewall`), stable across policy changes |
| **Existing NAT gateway (migration path)** | ⚠️ | Works **only with `flexible` connectivity**; inspected; NAT GW EIP kept; **logs show the NAT GW IP, not the workload** |
| EIP on a private instance | ✅ | Still inspected (unlisted domain blocked) |
| All egress through firewall (flow logs `traffic-path=9`) | ✅ | EC2, ECS host and public instance |
| S3 gateway endpoint bypass | ✅ (expected) | Not inspected, as documented |
| ECS tasks | ✅ | Same verdicts as EC2 in the same subnet |
| ECS container association | ⚠️ | Resolves task IPs (`ResolvedCidrCount: 1`) but can't be used in FIREWALL rules; IPS alert rule using it never fired |
| Monitor mode | ⚠️ | Passes everything, but logs have **no "would block" marker**; a shadow report must be derived |
| Monitor → Enforce switch | ✅ | **110 s**. NSM reported `IN_SYNC` after ~40 s, before it took effect |
| Rule change / rollback | ✅ | Policy change 54 s, rule-group edit ≤ 2 min, rollback 50 s |
| Firewall locked to NSM | ✅ / ⚠️ | Delete, logging, policy edits via Network Firewall API refused; **referenced rule groups stay editable outside NSM** |
| Alert / flow log schema | ✅ (changed) | Classic fields present plus new ones (`engine`, `firewall.hook/policy`, `verdict`, `ja4`); `proto` now a string in flow logs |
| TLS log | n/a | Accepted as a destination, no records (no TLS inspection on IGW policies) |
| CloudWatch Logs / S3 destinations | ✅ | Both work; S3 objects arrive ~6 min after the change |
| Log delivery delay | ✅ | ~**110 s** |
| CloudWatch metrics | ✅ | 17 metrics, Engine = `Firewall`, `IPS`, `System`, `NAT`; new NAT metrics |
| Alarms (per firewall + fleet-wide Metrics Insights) | ✅ | Both alarm types accepted |
| **Traffic analysis reports** | ❌ | Not available for IGW firewalls via NSM or API; [log-based replacement](#reports) |

## Lab

### Topology

```mermaid
flowchart TB
    NSM["AWS Network Security Manager<br/>policy lab-egress · scope tag fw-scope=lab<br/>deployment lab-deploy"]
    INET(("Internet<br/>test domains"))

    subgraph A["VPC lab-a · 10.10.0.0/16 · fw-scope=lab"]
        direction TB
        subgraph A_PRIV1["private-1 (AZ1) · outbound-only"]
            A1["EC2 lab-a-private-1"]
            ECSH["ECS container instance<br/>+ awsvpc tasks"]
        end
        subgraph A_PRIV2["private-2 (AZ2) · outbound-only"]
            A2["EC2 lab-a-private-2"]
        end
        subgraph A_PUB["public-1 (AZ1) · bidirectional"]
            AP["EC2 lab-a-public-1<br/>public IP"]
        end
        subgraph A_ISO["isolated-1 (AZ1) · exclude"]
            AI["EC2 lab-a-isolated-1<br/>no IGW route"]
        end
        AEP["Interface endpoints: SSM, ECS, Logs<br/>S3 gateway endpoint"]
        AFW{{"IGW + Automated Internet Firewall<br/>built-in NAT · 1 EIP per AZ"}}
    end

    subgraph B["VPC lab-b · 10.20.0.0/16 · fw-scope=lab"]
        direction TB
        subgraph B_PRIV1["private-1 (AZ1)"]
            B1["EC2 lab-b-private-1"]
        end
        subgraph B_PUB["public-1 (AZ1) · bidirectional"]
            NGW["NAT gateway (test N8)"]
        end
        BEP["Interface endpoints: SSM"]
        BFW{{"IGW + Automated Internet Firewall<br/>built-in NAT · 1 EIP per AZ"}}
    end

    subgraph T["VPC lab-target · 10.99.0.0/16 · not in scope"]
        TGT["Target server, public IP<br/>nginx 80/443/8080 · UDP echo 123/9999"]
        TIGW["IGW (no firewall)"]
    end

    subgraph OBS["Logs and metrics"]
        CWL["CloudWatch Logs<br/>/nfwlab/alert · flow · tls · vpcflow · ecs"]
        S3["S3 bucket (flow logs, test O5)"]
        CWM["CloudWatch metrics + alarms<br/>AWS/NetworkFirewall"]
    end

    NSM -. "creates and manages" .-> AFW
    NSM -. "creates and manages" .-> BFW

    A1 --> AFW
    A2 --> AFW
    ECSH --> AFW
    AP <--> AFW
    B1 -- "default route via NAT GW (N8)" --> NGW
    NGW --> BFW
    AFW <--> INET
    BFW <--> INET
    TIGW <--> INET
    TGT --- TIGW

    AFW -. logs .-> CWL
    BFW -. logs .-> CWL
    BFW -. "flow logs" .-> S3
    AFW -. metrics .-> CWM
    BFW -. metrics .-> CWM
```

**Reading the diagram:**
- **Arrows:** solid arrows are traffic paths; dotted arrows are management and telemetry.
- **Private subnets:** the default route goes to the internet gateway, so egress only exists through the firewall's built-in NAT.
- **lab-b private-1:** for test N8 its default route was moved to the NAT gateway.
- **Out of scope:** the target VPC is outside the firewall scope and acts as a server we control.
- **Instance access:** tests run over SSM Run Command through the interface endpoints. No inbound SSH is needed.

### Address plan

```
lab-a       10.10.0.0/16  tag fw-scope=lab    private-1 (AZ1), private-2 (AZ2), public-1, isolated-1
                                                + ECS cluster (1 container instance, awsvpc tasks in private-1)
lab-b       10.20.0.0/16  tag fw-scope=lab    private-1, public-1 (+ NAT gateway for test N8)
lab-target  10.99.0.0/16  tag fw-scope=none   target server with public IP: nginx 80/443/8080, UDP echo 123/9999
```

- **Routing:** private subnets route `0.0.0.0/0` straight to the internet gateway. With no firewall they have no internet access (N1), so any egress later has to come from the firewall's NAT.
- **Instance access:** instances are reached only through SSM endpoints. Tests run with SSM Run Command, and ECS tests run as one-shot tasks whose output goes to CloudWatch Logs.
- **NSM policy `lab-egress`:**
  - default subnet connectivity `outbound-only`
  - override: `subnet-role=public` → `bidirectional`
  - override: `subnet-role=isolated` → `exclude`
  - scope: VPCs tagged `fw-scope=lab`
- **Logging:** ALERT, FLOW and TLS logs go to CloudWatch Logs.

Scripts, in order: [`build.py`](lab/build.py) → [`rulegroups*.py`](lab/) → [`t_n1.py`](lab/t_n1.py) → [`deploy.py`](lab/deploy.py) → [`tests.py monitor …`](lab/tests.py) → [`set_mode.py ENFORCE`](lab/set_mode.py) → [`policy_v2.py`](lab/policy_v2.py) → [`tests.py enforce …`](lab/tests.py), [`t_n8.py`](lab/t_n8.py), [`t_misc.py`](lab/t_misc.py), [`t_ecs_*.py`](lab/), [`t_m2b_m3.py`](lab/t_m2b_m3.py), [`t_o5.py`](lab/t_o5.py), [`report.py`](lab/report.py) → [`sanitize.py`](lab/sanitize.py).

## Findings in detail

### NSM rule format (undocumented)

The API reference says the `configuration` of an NSM rule "depends on the rule's firewall type and rule type" but gives examples only for WAF. These are the formats we got working, by reading the validation errors:

- **One rule holds exactly one key.**
- **INSPECTION rules** (FirewallPolicyV2 content):
  - `PolicyMode`: `MONITOR` | `ENFORCE`
  - `FirewallDefaultAction`: `DROP` | `ACCEPT` | `REJECT` | `ALERT`
  - `StatefulEngineOptions`: `{"StreamExceptionPolicy": "DROP"|"REJECT"}`
  - `FirewallRuleGroupEntry`: `{"Priority": n, "ResourceArn": "<firewall-rulegroup ARN>"}`, singular, one group per rule. The plural `FirewallRuleGroupEntries` comes back as "not a recognised key".
  - `IpsRuleGroupEntry`: `{"ResourceArn": "<ips-rulegroup ARN>"}`
- **CONFIGURATION rules:**
  - `LoggingConfiguration`: the classic Network Firewall logging structure. The log group must already exist.
  - `EnabledAnalysisTypes`: always refused ("Given VPC is inaccessible from account").
- **Refused for IGW firewalls:** `PolicyVariables`, `StatefulDefaultActions`, `StatelessDefaultActions`, `TLSInspectionConfigurationArn`.
- **Policy updates replace the whole rule list.** `update_policy` overwrites the list, and `get_policy` returns entries keyed `ruleArn`, not `ruleIdentifier`. We dropped the logging, mode and allowlist rules by accident that way. NSM accepted it, and logs stopped without any warning. There were no policy snapshots to roll back to, because snapshots are only taken on request.

### Rule engine (S1, R1–R16)

- **S1 (which rule groups attach):**
  - Classic `STATEFUL` rule groups are refused ("rule group ARN is of incorrect entity type").
  - Only `FIREWALL` (next-gen) and `IPS` groups can be attached.
  - `FIREWALL` groups:
    - Domain lists can only be `ALLOWLIST`. `ALERTLIST` and `DENYLIST` are rejected.
    - Suricata strings may only use `accept`, `drop`, `reject` or `config` actions. Classic `alert`/`pass` is rejected.
  - `IPS` groups take classic Suricata strings only, with no domain lists.
- **R4 (default actions):** there is no equivalent of `aws:drop_established`.
  - Enforce run 1 combined `FirewallDefaultAction: DROP` with IPS `pass` rules. **Every** connection failed, including allowlisted ones, because the TCP handshake is dropped before an SNI exists ([results/enforce-v1-ips-only](results/enforce-v1-ips-only/)).
  - The working pattern: allow rules in **FIREWALL** groups (domain lists, or `FirewallRules` with `AcceptPriorHooks: true`), plus an **IPS** group of `alert` rules for visibility.
- **R1, R2, R5, R6 and R9 pass in Enforce:**
  - Listed domains return 200; unlisted (`www.iana.org`) and raw-IP HTTPS/HTTP return 000.
  - Port 8080 is blocked. An allowed `Host:` header on port 8080 passes, as in classic (HTTP_HOST matching isn't port-aware).
  - UDP 123 is allowed and UDP 9999 is blocked.
- **R3 (wildcards and duplicates):**
  - `.github.com` also matched the apex `github.com`. This is the documented behavior of next-gen domain lists, but it is different from classic Network Firewall, so migrated lists can become broader.
  - Apex + wildcard duplicates are rejected by both engines ("Targets has duplicate values").
- **R8 (SSH):** a `FirewallRules` accept on `SSH` / `SSH_REQUEST_BANNER_DONE` didn't let SSH through. Connections timed out.
- **R12 (source-scoped allowlist):**
  - A domain-list group with `HOME_NET = 10.20.0.0/16` also allowed lab-a (10.10.x). The group-level variable is ignored, and policy variables aren't allowed.
  - **Workaround:** a `FirewallRules` entry with `SourceIPs: 10.20.0.0/16` and `tls.sni` content gives lab-b 301 and lab-a 000.
- **R16:** a spoofed SNI or Host to an attacker-controlled IP passes, as in classic. Domain filtering trusts the client.
- **R10/R11:** ICMP is dropped in Enforce. A 3000-byte fragmented UDP datagram got no reply even in Monitor mode. No fragment setting exists.

### NAT and egress IPs (N1, E1, N7, N8)

- **N1:** before the firewall existed, private instances got 000 and the public instance got 200.
- **E1:**
  - The firewall allocates **one EIP per VPC per AZ**. The addresses are visible in `describe-addresses` with `ServiceManaged: igw-firewall`, and there's an `AllocatedEIPCount` metric.
  - Instances in different AZs leave from different IPs.
  - The IPs didn't change across 6 policy and rule updates.
- **N7:** with an EIP on a private instance, the internet sees the EIP, but traffic is **still inspected** (an unlisted domain is blocked).
- **N8: existing NAT gateway (lab-b private-1 → NAT gateway in a public subnet → IGW):**

  | Default subnet connectivity | Allowed domain | Unlisted domain | Public IP seen | Source IP in firewall log |
  |---|---|---|---|---|
  | `outbound-only` | **000** | 000 | none | none (no records) |
  | `flexible` | 200 | 000 (inspected) | **NAT gateway EIP** | **NAT gateway private IP** (10.20.11.5) |

  - **Coexistence needs `flexible`.** Under `outbound-only`, traffic through the NAT gateway is dropped silently.
  - **Egress IPs are kept.** Under `flexible`, the firewall skips its own NAT, so partners that allowlist the NAT gateway's IP keep working.
  - **Workload attribution is lost** in the firewall logs, because the source becomes the NAT gateway. VPC flow logs are needed to map flows back to instances.

### Traffic coverage (N2–N6)

- **N2:** every internet-bound egress record had VPC flow log `traffic-path = 9`. That covers the EC2 instances in both AZs, the ECS container instance and the public instance.
- **N3:** unsolicited inbound to the `bidirectional` public subnet was dropped by the default action. The alert log shows a steady stream of blocked internet scans.
- **N4:** the excluded isolated subnet had no egress. The "flexible mode opens isolated subnets" case was not exercised.
- **N5:** S3 through the gateway endpoint returned 307, so it isn't inspected (expected).
- **N6:** DNS resolution works for blocked names too.

### ECS

- **Verdicts:** ECS tasks (awsvpc, EC2 launch type, private subnet) got exactly the same verdicts as EC2 in the same subnet, in both Monitor and Enforce.
- **Image pulls:** task image pulls (`public.ecr.aws` plus a CloudFront domain) are visible in the logs. They have to be allowlisted, or pulled while in Monitor mode and then cached (`ECS_IMAGE_PULL_BEHAVIOR=prefer-cached`).
- **Container association:** `create-container-association` for the ECS cluster went `ACTIVE` and resolved the running task (`ResolvedCidrCount: 1`). However:
  - `FIREWALL` rule groups reject `IPSetReferences` ("not supported in FIREWALL rule groups"), so task IPs can't be used as a source in allow rules.
  - An `IPS` alert rule with `@ECS_TASKS` as source was accepted by NSM but **never fired**.

### Logs (O1–O6, R7, O9)

- **O1/O2 (schema):** sample records are in [`results/enforce/O1-O2-raw-records.txt`](results/enforce/).
  - **Classic fields are present:** `firewall_name`, `availability_zone`, `event_timestamp`, `event.event_type`, `event.src_ip/src_port/dest_ip/dest_port`, `event.alert.action` (`allowed`/`blocked`), `signature_id`, `signature`, `rev`, `severity`, `event.tls.sni`, `event.http.hostname`, `event.netflow.*`.
  - **New fields:** `event.alert.engine` (`fw` = next-gen firewall engine, `td` = IPS engine), `event.firewall.hook` and `event.firewall.policy` (for example `drop:flow,alert`, `accept:hook,alert`), `event.verdict.action`, `event.tls.ja4`, `event.tls.client_alpns`, `event.aws_metadata.resource_arn` (the NSM-generated policy), and `event.tcp.*` flags in flow records.
  - **Breaking change:** `event.proto` is the string `"TCP"` in flow records too. Classic flow logs used a number.
  - **Default-action records:** blocked by default action → sid `2201001` "SURICATA FW default app policy" (carries the SNI or Host) or `2201000` "default packet policy".
- **O3:** `event.src_ip` is the private instance or task IP (10.10.x, 10.20.x), except behind a NAT gateway (see N8).
- **O4:** `firewall_name` is the **VPC ID**. Log streams are named `/aws/network-firewall/<alert|flow>/<vpc-id>_<yyyy-mm-dd-hh>`.
- **O6:** about **110 s** from request to ingestion.
- **R7 (visibility of allowed traffic):**
  - Allowed connections matched by a FIREWALL domain list **don't log**.
  - An IPS group of `alert` copies of the allowlist gives `allowed` records with the domain (engine `td`, sid 1000–1007).
  - FIREWALL `FirewallRules` with `AlertEnabled: true` log as well.
- **O9 (Monitor mode):**
  - Every connection succeeded, and every record says `action: allowed`, `verdict: accept`.
  - The FW engine logs the SNI or Host of *all* flows under sid 2201001.
  - There is **no field marking what enforcement would block**. A shadow-mode report has to be built by subtracting allowlisted domains (the IPS alert sids) from everything seen.
- **TLS log:** the `TLS` log type is accepted as a destination but produced no records (only AWS's delivery-validation stream).

### O5: S3 destination

Changing the NSM `lab-logging` rule to send FLOW logs to S3, while ALERT and TLS stay in CloudWatch, was accepted. The prefix marker appeared within a minute, and the first gzipped log file arrived about 6 minutes later:

`nfw/AWSLogs/<account>/network-firewall/flow/us-east-1/<vpc-id>/2026/12/02/02/<account>_network-firewall_flow_us-east-1_<vpc-id>_<yyyymmddhhmm>_<hash>.log.gz`

The records have the same JSON schema as in CloudWatch Logs ([`results/enforce/O5-s3.txt`](results/enforce/O5-s3.txt)). Each log type has a single destination: ALERT, FLOW and TLS can each go to one place.

### Metrics and alarms (O7, O8)

Namespace `AWS/NetworkFirewall`, dimensions `FirewallName` (= VPC ID), `AvailabilityZone` and `Engine`:

| Engine | Metrics |
|---|---|
| `Firewall` | `DroppedPackets`, `PassedPackets`, `RejectedPackets`, `ReceivedPackets`, `ReceivedBytes`, `FirewallDefaultActionApplied` |
| `IPS` | `DroppedPackets`, `PassedPackets`, `RejectedPackets` |
| `System` | `InvalidDroppedPackets`, `OtherDroppedPackets`, `ReceivedPackets`, `ReceivedBytes`, `StreamExceptionPolicyPackets`, `TLSReceivedPackets` |
| `NAT` | `AllocatedEIPCount`, `ErrorPortAllocation` |

A per-firewall `DroppedPackets` alarm and a fleet-wide Metrics Insights alarm (`SELECT SUM(DroppedPackets) FROM SCHEMA("AWS/NetworkFirewall", AvailabilityZone, Engine, FirewallName)`) were both accepted.

### Reports

Traffic analysis reports (`StartAnalysisReport` / `GetAnalysisReportResults`, the per-domain hits and unique-sources report of classic Network Firewall) are **not available** for IGW firewalls in the preview:

- the report APIs reject the `igw-firewall` ARN ("Resource Type and Arn(Type in Arn) do not match") and don't find it by name
- `UpdateFirewallAnalysisSettings` is refused ("IGW Firewalls must be created and updated through AWS Network Security Manager")
- the NSM configuration rule `EnabledAnalysisTypes` is refused

[`lab/report.py`](lab/report.py) rebuilds the same columns from the alert log with CloudWatch Logs Insights: domain, type, action, hits, unique sources, first and last seen, per firewall. Output: [`results/enforce/REPORT-from-logs.md`](results/enforce/REPORT-from-logs.md).

### Management (S2, S3, M1–M4, M7, M8, scope)

- **M1:** everything can be created and changed through the `network-security-manager` API. This needs botocore ≥ 1.44; AWS CLI v2.36 doesn't have the service yet.
- **S2:** deployment → firewalls `READY` in 548 s → NSM `IN_SYNC` at ~630 s.
- **Scope:**
  - Only the two tagged VPCs were picked up. The default VPC, the untagged target VPC and an unrelated VPC stayed `NOT_APPLICABLE`.
  - Each AZ shows a sync state. Only AZs with subnets went `READY`.
- **S3:** the generated `firewall-policy-v2` (`NSM-<id>`) is readable through `DescribeFirewallPolicyV2` and matches the NSM rules exactly.
- **M2 (lock):** these calls are all refused for the IGW firewall and its policy:
  - `DeleteFirewall`
  - `UpdateFirewallDeleteProtection`
  - `UpdateLoggingConfiguration`
  - `UpdateFirewallAnalysisSettings`
  - `UpdateFirewallPolicyV2`

  **But** the rule groups that the policy *references* can still be changed directly with `UpdateRuleGroup`, outside NSM, and the change goes live in under a minute. IAM has to restrict `network-firewall:UpdateRuleGroup` on those groups.
- **M3/M4:** a policy change took 54 s, a rule-group edit under ~2 min, and a rollback 50 s.
- **M7:** Monitor → Enforce took 110 s. NSM went back to `IN_SYNC` after ~40 s, **before** the change was in effect, so `IN_SYNC` can't be used as a "change applied" signal in a pipeline.
- **M8:** the SSM Run Command smoke test worked as a pipeline gate. It correctly reported `Failed` while the R12 scoping problem let `www.wikipedia.org` through.
- **Not in scope for this run:** M5/M6 (dev → stage → prod promotion, approval gate), C1 (24 h cost reconciliation), R13–R15, R17, E2/E3, N9–N11, M9/M10.

## Results vs AWS documentation

On 2026-12-02 we compared the results with the AWS Network Firewall developer guide (automated internet firewall, Next Generation policy, firewall rule group, quota and CloudWatch pages) and the Network Security Manager developer guide. The guide pages on getting started, engine hooks, analysis reports and TLS logs were not reviewed.

### Contradicts the documentation

| Test | Documentation says | We observed |
|---|---|---|
| R12 source-scoped domain list | Generated domain rules match `HOME_NET`, which can be set in the rule group's `RuleVariables` | `HOME_NET = 10.20.0.0/16` on the group was ignored: lab-a (10.10.x) was allowed. An explicit `SourceIPs` in `FirewallRules` works. Likely a preview defect |

### Partly matches

| Test | Documentation says | We observed |
|---|---|---|
| M7 sync status | A resource matching the effective configuration is `IN_SYNC` | `IN_SYNC` ~40 s after the change; traffic changed only at 110 s. It is not a reliable "applied" signal |
| ECS container association | IP set references (including container associations) are supported in IPS rule groups, not in firewall rule groups | FIREWALL group rejected it (matches). The IPS alert rule referencing it was accepted but never fired (not explained in docs) |

### Matches the documentation

| Test | Documentation | Result |
|---|---|---|
| R3 wildcard | `.example.com` matches `example.com` and all subdomains | Same |
| R4 default actions | Drop (default), Accept, Alert, Reject; explicit accept needed at each connection hook | Same; no "drop established", which explains why Enforce run 1 blocked everything |
| Domain lists | Generated only as accept (allowlist) rules in firewall rule groups | Same (`ALERTLIST`/`DENYLIST` rejected) |
| O9 Monitor mode | Evaluates and logs every connection, blocks nothing | Same (no "would block" marker is documented or present) |
| N8 NAT gateway | Traffic behind a NAT gateway is filtered, not re-NATed, keeps the NAT gateway IP (flexible connectivity) | Same |
| E1 built-in NAT | Separate NAT IP addresses per VPC | Same (one per VPC per AZ) |
| N2 flow logs | `traffic-path = 9` for egress processed by the firewall | Same |
| O7 metrics | `AWS/NetworkFirewall`, Engine `Firewall`/`IPS`/`System`, `FirewallDefaultActionApplied` etc. | Same |

### Not covered by the documentation (new information from this test)

- **Rule groups and rule format**
  - Classic `STATEFUL` rule groups are refused. Only `FIREWALL` and `IPS` groups attach.
  - The NSM rule `configuration` keys for IGW firewalls (see [NSM rule format](#nsm-rule-format-undocumented)).
- **Connectivity and NAT**
  - With an existing NAT gateway and `outbound-only` connectivity, traffic is dropped silently.
  - Firewall logs show the NAT gateway private IP, not the workload's.
  - One EIP per AZ, stable across policy changes.
  - The `NAT` engine metrics `AllocatedEIPCount` and `ErrorPortAllocation`.
- **Logs and reports**
  - Log field names for IGW firewalls, the ~110 s delivery delay, and empty TLS logs.
  - Traffic analysis reports are not available for IGW firewalls.
- **Management and rules**
  - The Network Firewall API refuses changes to IGW firewalls and their policies, **but referenced rule groups stay editable outside NSM**.
  - An SSH accept rule on `SSH_REQUEST_BANNER_DONE` did not pass SSH.

## Reproducing

1. **Python environment:** Python 3.11+ and `pip install "boto3>=1.44"`.
2. **AWS account:** a sandbox account with admin rights. Set `AWS_PROFILE` and `AWS_REGION=us-east-1`.
3. **Run the scripts** in the order listed under [Lab](#lab).
   - Everything is tagged `lab=nfwlab`.
   - Runtime state goes to `raw-output/` (git-ignored, because it contains account IDs and IPs).
   - The lab costs roughly $1–1.5 per hour while running (firewall per VPC per AZ, interface endpoints, NAT gateway, small instances).
4. **Tear down:** run [`lab/teardown.py`](lab/teardown.py). It deletes everything the lab created, in dependency order, using the IDs recorded in `raw-output/state.json`, and it is safe to re-run. In our run, deleting the NSM deployment removed the IGW firewalls in about 5 minutes and **released their service-managed NAT EIPs automatically** (the last part of test E1).

## Disclaimer

This is an independent test, not affiliated with AWS. Results are from a preview service on one day, in one Region, in one account.
