# Posture-management-with-Defender-for-cloud-and-Azure-Policy
Hands-on Azure security project aligned with SC-900: identity and MFA, least-privilege RBAC, Azure Policy, KQL detection and alerting, MITRE ATT&amp;CK mapping, and DevSecOps with secret scanning. Includes scripts, queries and evidence.

**Objective:** create a realistic misconfiguration, detect it, block a related mistake with a guardrail and fix it.
**Exam relevance:** CSPM, Secure Score, security recommendations, Azure Policy, defence in depth.

> **In plain language:** a building inspector walks around with a checklist. I deliberately left a door open to the whole internet, watched the inspector flag it, then locked it so that only one trusted address could enter. A second rule stopped anyone from building in the wrong place at all.

## Baseline posture management

Defender for Cloud's Foundational CSPM provides the Secure Score and recommendations. Workload-protection plans were left off, to keep the scope on posture management.


<table>
<tr><td width="33%" valign="top"><img src="https://github.com/user-attachments/assets/5f02404a-6931-4f7b-ada1-b32225d96831" />
 S20</b> Defender plans. Foundational CSPM on, workload plans off.</sub></td><td width="33%" valign="top"><img src="https://github.com/user-attachments/assets/1d01c84e-310a-47d3-ace0-89f33ecf7a44" valign="top"><img src="https://github.com/user-attachments/assets/55a62b58-5232-4d30-859d-b6a447a7f5d1" /><br><sub><b>Fig. S25</b> Recommendations. Recommendations from Defender and Advisor.</sub></td></tr>
</table>


## Misconfiguration, detection and remediation

An NSG rule allowing SSH from any source was created. No VM is attached, so nothing is exposed, but the pattern is a classic entry point. A custom Azure Policy ([`policies/nsg-open-ports.json`](../policies/nsg-open-ports.json)) audits NSG rules that allow management ports from the internet.

```bash
az network nsg rule create --resource-group "$RG" --nsg-name nsg-weak --name allow-ssh-any \
  --priority 100 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges 22 --source-address-prefixes "*" --destination-address-prefixes "*"

az policy definition create --name audit-open-mgmt-ports --mode All \
  --display-name "Audit NSG rules open to the internet on management ports" \
  --rules policies/nsg-open-ports.json
```

The rule was then restricted to a single IP address and the policy re-evaluated ([`scripts/03b-fix-nsg.sh`](../scripts/03b-fix-nsg.sh)).


<table>
<tr><th width="50%">Before</th><th width="50%">After</th></tr>
<tr><td width="50%" valign="top"><img src="../screenshots/part-06-defender-policy/S22-part6-nsg-weak-rule-before.png" alt="S22: NSG rule" width="100%"><br><sub><b>Fig. S22</b> NSG rule. allow-ssh-any with source Any.</sub></td><td width="50%" valign="top"><img src="../screenshots/part-06-defender-policy/S26-part6-nsg-rule-restricted-after.png" alt="S26: NSG rule" width="100%"><br><sub><b>Fig. S26</b> NSG rule. Source limited to a single IP address.</sub></td></tr>
<tr><td width="50%" valign="top"><img src="../screenshots/part-06-defender-policy/S23-part6-policy-noncompliant-before.png" alt="S23: Policy compliance" width="100%"><br><sub><b>Fig. S23</b> Policy compliance. Custom policy flags the NSG as non-compliant.</sub></td><td width="50%" valign="top"><img src="../screenshots/part-06-defender-policy/S27-part6-policy-compliant-after.png" alt="S27: Policy compliance" width="100%"><br><sub><b>Fig. S27</b> Policy compliance. NSG reported as compliant after re-scan.</sub></td></tr>
</table>


## Guardrail: allowed locations

The built-in **Allowed locations** policy denies deployments outside the approved region. A deployment to another region was refused and left an event in the Activity log, which is investigated in Part 7.


<table width="60%">
<tr><td width="100%" valign="top"><img src="../screenshots/part-06-defender-policy/S24-part6-allowed-locations-denied.png" alt="S24: Guardrail" width="100%"><br><sub><b>Fig. S24</b> Guardrail. Allowed locations policy denies a forbidden region.</sub></td></tr>
</table>


## Findings

| Misconfiguration | Why it is dangerous | Attack path | Fix | Detection |
|---|---|---|---|---|
| SSH open to Any | Exposes a management port to brute force | Internet, then VM, then lateral movement | Restrict sources, JIT or Bastion later | Custom Azure Policy audit |
| Unapproved regions | Breaks governance and monitoring | Shadow resources outside oversight | Allowed locations policy | Policy deny, Activity log |
| Owner at subscription scope | Excess privilege | One stolen account owns everything | Least privilege, PIM (P2) | Activity log role assignment query |
| No MFA for administrators | Password-only admin access | Stolen password becomes admin access | Security defaults or Conditional Access | Defender recommendation |

Public blob access and old TLS versions are classic storage findings. They are documented conceptually, because no storage account was deployed in this project.

---

[Previous: Part 5. Conditional Access design](part-05-conditional-access-design.md) | [README](../README.md) | [Next: Part 7. Logging, KQL, alerting and investigation](part-07-logging-kql-alerting.md)
