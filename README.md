# Azure Security Lab: Identity, Access, Detection and DevSecOps

<img width="629" height="457" alt="Screenshot 2026-12-08 at 11 21 09" src="https://github.com/user-attachments/assets/b7a77296-d91b-4bd1-b942-2e097f4ac181" />

I built this lab to learn how a small company's Microsoft Azure environment is secured and monitored, and to prove it with evidence. It runs in an Azure subscription with a Microsoft Entra ID tenant. It covers identity protection, least-privilege access, finding and fixing risky settings with Azure Policy, logging and alerting with KQL, MITRE ATT&CK mapping and a DevSecOps pipeline. After building each control, I tested it by trying actions that should fail and by checking what showed up in the logs.

```text
Microsoft Entra ID        users and groups, security defaults, MFA, SSPR
        |
Azure subscription        RBAC and custom role, Defender for Cloud (Foundational CSPM)
        |
        +-- rg-sc900-lab  network security group, Azure Policy, Log Analytics, e-mail alert

Azure DevOps              repo with branch policy --> pipeline (gitleaks scan) <-- self-hosted agent on a Mac
```

*The architecture. Everything shown was deployed, except Conditional Access, Identity Protection, PIM and Microsoft Sentinel. They need a higher licence, so I designed, reviewed or reproduced them by hand (see [Project Status](#project-status)).*

---

## Table of Contents
1. [Project Overview](#project-overview)
2. [Project Status](#project-status)
3. [Technologies Used](#technologies-used)
4. [Repository Structure](#repository-structure)
5. [Phase 1: Environment and Identity](#phase-1-environment-and-identity)
6. [Phase 2: Access Control with RBAC](#phase-2-access-control-with-rbac)
7. [Phase 3: Conditional Access Design](#phase-3-conditional-access-design)
8. [Phase 4: Posture Management](#phase-4-posture-management)
9. [Phase 5: Logging, Alerting and Investigation](#phase-5-logging-alerting-and-investigation)
10. [Phase 6: PowerShell Administration](#phase-6-powershell-administration)
11. [Phase 7: MITRE ATT&CK](#phase-7-mitre-attck)
12. [Phase 8: DevSecOps with Azure DevOps](#phase-8-devsecops-with-azure-devops)
13. [Phase 9: Compliance and Clean Up](#phase-9-compliance-and-clean-up)
14. [Lessons Learned](#lessons-learned)
15. [Security Notes](#security-notes)

---

## Project Overview
Cloud security comes down to five questions: who can sign in, what can they do, which settings are risky, who changed what, and are secrets leaking. In this project I played the first security engineer at a fictional company, **Contoso Lab**. Management wanted (a) staff to sign in safely, (b) admins to have only the access they need, (c) visibility into risky configuration, (d) alerts when privileges change, and (e) a code pipeline that does not leak secrets. I built the controls for each point and then tested them.

The setup can be explained as an office building:
* **Microsoft Entra ID:** the badge office
* **MFA (multi-factor authentication):** the guard who asks for a second proof
* **Azure RBAC:** the keycards that open only the doors your job needs
* **Conditional Access:** the rulebook for who may enter and when
* **Azure Policy and Defender for Cloud:** the inspector with a checklist
* **Activity log and KQL:** the cameras and the visitor logbook
* **Alert rule:** the alarm that emails the manager
* **MITRE ATT&CK:** the catalogue of how burglars really operate
* **Azure DevOps pipeline:** the builders, who must not leave keys in the blueprints

## Project Status
Everything in the lab was deployed and tested, except the capabilities that need a higher licence or a service I chose not to deploy. For those I did the part that was possible.

| Capability | What I did | Why |
|---|---|---|
| Conditional Access | Designed five policies and reasoned through scenarios | Needs Entra ID P1 |
| Identity Protection, PIM | Reviewed the blade and explained how they work | Need Entra ID P2 |
| Microsoft Sentinel | Reproduced the workflow with Log Analytics, KQL, an e-mail alert and an investigation method | Not deployed in this project |
| Sign-in log analytics | Read the 7-day sign-in log in Entra and practised KQL on Microsoft's demo workspace | Export to a workspace needs P1 or P2 |
| Virtual machines, storage accounts | Not deployed. Storage findings are documented conceptually | Out of scope |

## Technologies Used
* **Cloud:** Microsoft Azure (resource groups, RBAC, Azure Policy, network security groups, Activity log, Log Analytics, Azure Monitor alerts)
* **Identity:** Microsoft Entra ID (security defaults, MFA, SSPR, Identity Secure Score)
* **Posture:** Microsoft Defender for Cloud (Foundational CSPM) and Azure Advisor
* **Detection:** KQL and Azure Monitor activity log alerts
* **Threat modelling:** MITRE ATT&CK and ATT&CK Navigator
* **DevSecOps:** Azure DevOps (branch policies, Library, workload identity federation, self-hosted agent) and gitleaks
* **Automation:** Azure CLI, Bash and PowerShell 7 (Az and Microsoft Graph)
* **Workstation:** MacBook Air M1, macOS and Homebrew

## Repository Structure
```text
azure-security-lab/
├── README.md        # Screenshots are embedded directly in this file
├── screenshots/     # One folder per lab part
├── docs/            # Detailed write-up per part
├── scripts/         # Azure CLI scripts (PowerShell in scripts/powershell)
├── kql/             # KQL queries
├── policies/        # Custom Azure Policy definition
├── roles/           # Custom RBAC role template
├── pipelines/       # azure-pipelines.yml
└── tools/           # Git hook and screenshot helpers
```

Click any screenshot to enlarge it.

---

## Phase 1: Environment and Identity

### Step 1: Tenant, Subscription and Resource Group

| Entra tenant overview | Subscription and tenant |
|:---:|:---:|
| Entra tenant overview<img src="https://github.com/user-attachments/assets/8a8b264e-4411-4509-a7cd-e76669a088cf" alt="S01 Entra tenant overview" width="500" /> | Resource group overview with its region(<img src="https://github.com/user-attachments/assets/3f706779-0661-493a-847f-71b46418dfb8" alt="Subscription and tenant" width="500" />
 

I recorded the tenant and its licence (Entra ID Free), then the subscription and the tenant it belongs to. The licence decides which security features are available, so everything else depends on it. I created a resource group called `rg-sc900-lab` to keep everything in the project in one place. When the lab was finished, I could delete the whole group at once.

```bash
az group create --name "$RG" --location "$LOC"
```

### Step 2: Users and Groups

| Test users | Security groups |
|:---:|:---:|
| User list with all the 3 test users<img src="https://github.com/user-attachments/assets/ff727f95-e037-4019-a3fa-ba6a85802e83" /> | The members of the 3 groups <img src="https://github.com/user-attachments/assets/0077dc4f-e340-4037-abd4-72cbab9802c2" />
 
| *The three test users* | *Members of the three security groups* |

I created three cloud-only users and put each in a security group that matches their job:

| User | Role in the scenario | Group |
|------|----------------------|-------|
| `alice.admin` | Help-desk operator | `SG-Helpdesk` |
| `bob.reader` | Read-only auditor | `SG-Auditors` |
| `carol.user` | Standard employee, used for MFA and sign-in tests | `SG-Employees` |

Giving access to groups instead of individuals keeps permissions easy to audit and change when people move roles.

### Step 3: Security Defaults and MFA

| Security defaults | MFA registration | Authentication details |
|:---:|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/afebf3ab-822b-4025-be49-b29d82c78140" width="300"/> | <img src="https://github.com/user-attachments/assets/07be1401-41a5-4028-a4c8-a326cfc6bac5" width="300"/>
 | <img src="https://github.com/user-attachments/assets/c1e2a02e-cd1f-479f-ac48-f36c19117636" width="300"/> |

Security defaults are Microsoft's baseline identity policy. They make every user register for MFA, require MFA for administrators and privileged actions, and block old sign-in methods that cannot do MFA. They cannot exclude any account, so I first registered two sign-in methods for my own admin account to avoid locking myself out.

Then Carol signed in, was prompted to register Microsoft Authenticator, and the Entra sign-in log confirmed that her authentication succeeded.

### Step 4: Self-Service Password Reset and Identity Secure Score

| Self-service password reset | Identity Secure Score |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/68457d25-c840-4723-b02c-a470358a1c68" /> | <img src="https://github.com/user-attachments/assets/252242c2-6e2b-4f60-a1ac-05eabadf2869" /> |
| *Password reset properties with SSPR enabled* | *Identity Secure Score shows N/A: the tenant is new* |

I enabled self-service password reset, so users can recover access without a help-desk ticket while still being verified. The Identity Secure Score shows **N/A** because the tenant was created today and the score had not been calculated yet. It fills in later with a list of recommended improvements.

### Step 5: Identity Protection (Reviewed)

<img src="https://github.com/user-attachments/assets/39dead77-ac7f-4887-bef5-db4ad8d6d1f4" />

*Identity Protection is a premium capability, reviewed read-only*

Identity Protection needs Entra ID P2, so I only reviewed it and documented how it works. It scores **user risk** (is this account compromised?) and **sign-in risk** (is this sign-in suspicious?), spots patterns such as anonymous IP addresses, leaked credentials and impossible travel, and can drive policies that require MFA, force a password change or block the sign-in.

| Capability | Free | P1 | P2 |
|---|---|---|---|
| Users, groups, app registrations | Yes | Yes | Yes |
| Security defaults and MFA | Yes | Yes | Yes |
| SSPR for cloud users | Yes | Yes | Yes |
| Conditional Access | No | Yes | Yes |
| Identity Protection, PIM | No | No | Yes |

---

## Phase 2: Access Control with RBAC

### Step 6: Preparing the Subscription

<img src="https://github.com/user-attachments/assets/ead8c4ee-fdf8-41c8-966f-5d45212a2dc5" />

*Microsoft.Network resource provider registered on the subscription*

A new subscription has to register the **Microsoft.Network** resource provider before network resources can be created. This is a one-time step and I did it before creating the first network security group.

### Step 7: Built-in Role at Resource Group Scope

| Role assignment | Access denied (built-in role) |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/36da7b1f-053a-4377-a687-69000db22a26" /> | <img src="https://github.com/user-attachments/assets/bfacc2e3-173c-4a68-8579-3a1cd439b2e9" /> |
| *bob.reader is the principal with the Reader role* | *Creating a network security group fails for Bob* |

I gave `bob.reader` the **Reader** role on the resource group only, not on the whole subscription. When Bob tried to create a network security group, it failed with an authorisation error. That refusal is the proof that his access is limited correctly.

```bash
az role assignment create --assignee "$BOB" --role "Reader" \
  --scope "/subscriptions/$SUB/resourceGroups/$RG"
```

Files: [`scripts/02-rbac.sh`](scripts/02-rbac.sh)

### Step 8: Custom Role

| Custom role assignment | Access denied (custom role) |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/dc16a413-a1ac-4f07-a606-0ff29a3d0421" /> | <img src="https://github.com/user-attachments/assets/a57c3178-6fda-46cc-adfd-5901d9d0e991" /> |
| *az role assignment list for alice.admin shows the custom role* | *Adding an inbound rule fails: Alice has read permission only* |

I created a custom role, `SC900 NSG Reader`, that can only read network security groups and the resource group. I assigned it to Alice. She can view the network security group, but adding an inbound security rule is denied because she only has read permission.

```json
"Actions": [
  "Microsoft.Network/networkSecurityGroups/read",
  "Microsoft.Resources/subscriptions/resourceGroups/read"
]
```

Files: [`roles/sc900-nsg-reader.json.template`](roles/sc900-nsg-reader.json.template)

---

## Phase 3: Conditional Access Design

### Step 9: Licence Boundary and Policy Design

| Conditional Access licence | Policy design |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/ef5dd037-a2d3-467c-b032-da178f6132cf" /> | <img src="https://github.com/user-attachments/assets/f2dc7143-6bc0-45e8-a61f-47163889539c" /> |
| *Conditional Access needs Entra ID P1* | *Design of five baseline policies* |

Conditional Access looks at signals (user, location, device, app, risk) and decides to allow, require MFA or block. Creating policies needs Entra ID P1, so I documented the licence boundary and designed the policies ready to deploy. Every policy starts in **report-only** mode and excludes an emergency account, so a mistake cannot lock everyone out.

| Policy | Users | Target | Condition | Grant | ATT&CK mitigated | Covered today by |
|---|---|---|---|---|---|---|
| CA01 Require MFA for employees | SG-Employees | All resources | None | Require MFA | T1078.004, T1110 | Security defaults |
| CA02 Require MFA for admins | Administrator roles | All resources | None | Require MFA | T1078.004 | Security defaults |
| CA03 Block legacy authentication | All users | All resources | Legacy clients | Block | T1110.003 | Security defaults |
| CA04 Block unexpected countries | SG-Employees | All resources | Country not on allowed list | Block | T1078.004 | Not covered |
| CA05 MFA for Azure management | All users | Azure Management | None | Require MFA | T1078.004, T1098.003 | Security defaults |

I also reasoned through four sign-in scenarios, the way the What If tool would:

| Scenario | Policies that apply | Decision |
|---|---|---|
| Employee signs in to the Azure portal from Sweden on a new browser | CA01, CA05 | Require MFA |
| Employee signs in from a country not on the allowed list | CA04 | Block |
| Help-desk user signs in with a legacy IMAP client | CA03 | Block |
| Administrator signs in to Azure management from Sweden | CA02, CA05 | Require MFA |

---

## Phase 4: Posture Management

### Step 10: Defender for Cloud

| Defender plans | Defender for Cloud overview | Recommendations |
|:---:|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/413faa37-3ce6-4aa2-ad41-d435980524e9" /> | <img src="https://github.com/user-attachments/assets/a0879f74-8574-4201-9bc7-9f2743a9206a" />
 | <img src="https://github.com/user-attachments/assets/48904ccc-2509-49f9-80c7-69c9e7da29d6" /> |
| *Foundational CSPM on, workload plans off* | *Overview with Secure Score and recommendations* | *Recommendations blade* |

Defender for Cloud scores the security posture of the subscription and lists recommendations. I used the Foundational CSPM plan and left the workload-protection plans off, to keep the scope on posture management. Azure Advisor adds its own security recommendations.

### Step 11: Creating a Misconfiguration

![S51 Rule creation](screenshots/part-06-defender-policy/S51-part6-nsg-rule-created-cli.png)

*allow-ssh-any created from Bash*

I created an NSG rule that allows SSH (port 22) from any source. There is no VM behind it, so nothing is exposed, but it is a classic entry point for brute-force attacks.

```bash
az network nsg rule create --resource-group "$RG" --nsg-name nsg-weak --name allow-ssh-any \
  --priority 100 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges 22 --source-address-prefixes "*" --destination-address-prefixes "*"
```

### Step 12: Detecting and Fixing It with Azure Policy

| Before | After |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/96482aa0-9b4f-4c5e-bbee-9025319c625d" /> | <img src="https://github.com/user-attachments/assets/082ab6b2-932b-444b-874e-f1695447c190" /> |
| *Inbound rules: allow-ssh-any with source Any* | *Rule restricted to a single source IP (redacted)* |
| ![S23 Policy compliance](screenshots/part-06-defender-policy/S23-part6-policy-noncompliant-before.png) | <img src="https://github.com/user-attachments/assets/bc2d2a5f-9cfe-4cad-8583-b8e0f1d3d27a" /> |
| *Policy flags the NSG as non-compliant* | *NSG reported as compliant after remediation* |

I wrote a custom Azure Policy that audits NSG rules allowing management ports (22, 3389) from the internet. It flagged `nsg-weak` as non-compliant. I then restricted the rule to a single IP address and re-ran the evaluation, and the NSG became compliant.

Files: [`policies/nsg-open-ports.json`](policies/nsg-open-ports.json), [`scripts/03-weak-nsg-and-policy.sh`](scripts/03-weak-nsg-and-policy.sh), [`scripts/03b-fix-nsg.sh`](scripts/03b-fix-nsg.sh)

### Step 13: Guardrail with Allowed Locations

![S24 Guardrail](screenshots/part-06-defender-policy/S24-part6-allowed-locations-denied.png)

*RequestDisallowedByPolicy: deployment to a forbidden region is refused*

The built-in **Allowed locations** policy denies deployments outside the region I approved. A deployment to another region was refused, and the denial was also written to the Activity log, which I investigated in Phase 5.

| Misconfiguration | Why it is dangerous | Fix | Detection |
|---|---|---|---|
| SSH open to Any | Exposes a management port to brute force | Restrict sources, JIT or Bastion later | Custom Azure Policy audit |
| Unapproved regions | Breaks governance and monitoring | Allowed locations policy | Policy deny, Activity log |
| Owner at subscription scope | One stolen account owns everything | Least privilege, PIM (P2) | Activity log role assignment query |
| No MFA for administrators | Stolen password becomes admin access | Security defaults or Conditional Access | Defender recommendation |

---

## Phase 5: Logging, Alerting and Investigation

### Step 14: Collecting the Activity Log

| Activity log | Workspace controls | Log export |
|:---:|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/7edb9052-af42-4386-b7f0-d45a2f8b5c03" /> | ![S29 Workspace controls](screenshots/part-07-logging-kql-alerting/S29-part7-workspace-daily-cap.png) | ![S30 Log export](screenshots/part-07-logging-kql-alerting/S30-part7-diagnostic-setting-export.png) |
| *Activity log filtered to the lab* | *Daily ingestion cap and retention* | *Activity log exported to the workspace* |

| Log streaming | Data in the workspace |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/7434e843-e605-4df7-af54-7726ad3c9f78" /> | <img src="https://github.com/user-attachments/assets/31c734e0-83e2-4dc3-89f5-6536f4f7440a" /> |
| *Azure Activity data streaming live* | *Activity data now available in the workspace* |

The portal keeps 90 days of Activity log history. I sent it to a Log Analytics workspace with a 0.1 GB daily ingestion cap and 30-day retention, using a diagnostic setting on the subscription. Then I confirmed that data was streaming in.

```bash
az monitor log-analytics workspace create --resource-group "$RG" --workspace-name "$LAW" \
  --location "$LOC" --sku PerGB2018 --retention-time 30 --quota 0.1
```

Files: [`scripts/04-log-analytics.sh`](scripts/04-log-analytics.sh)

### Step 15: Investigating with KQL

| KQL: role assignments | KQL: NSG changes |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/6445afb7-4faf-4aa8-b0fa-ab1054a9e443" /> | ![S32 KQL: NSG changes](screenshots/part-07-logging-kql-alerting/S32-part7-kql-nsg-changes.png) |
| *Query: who changed role assignments* | *Query: changes that affect network exposure* |

To have something to investigate, I created events on purpose: a role assignment created and removed, an NSG rule added and deleted, and the policy denial from Step 13. Then I asked the logbook who changed what:

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
| project TimeGenerated, Caller, CallerIpAddress, ActivityStatusValue, ResourceGroup
| order by TimeGenerated desc
```

Files: [`kql/`](kql/), [`scripts/05-generate-events.sh`](scripts/05-generate-events.sh)

### Step 16: E-mail Alert on Role Changes

| Configuration | Confirmation |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/45dbdfde-499c-48b8-81d1-110532f0f461" /> | ![S55 Action group confirmation](screenshots/part-07-logging-kql-alerting/S55-part7-action-group-confirmation.png) |
| *Activity log alert that notifies my e-mail address* | *Confirmation: added to the action group ag-sc900* |
| ![S56 Alert rule enabled](screenshots/part-07-logging-kql-alerting/S56-part7-alert-rule-activated.png) | ![S34 Alert fired](screenshots/part-07-logging-kql-alerting/S34-part7-alert-email-received.png) |
| *Azure Monitor alert rule activated* | *alert-role-assignment fired after a role change* |

I created an action group that sends e-mail and an Activity log alert rule, `alert-role-assignment`, that fires when a role assignment is created. The confirmation e-mail showed that the action group works, and the alert e-mail arrived after I changed a role.

To treat an alert like an incident I used a repeatable method:

| Question | Where the answer comes from |
|---|---|
| What happened, and when? | `kql/01-role-assignments.kql` |
| Who did it, and from where? | `Caller` and `CallerIpAddress` |
| Did it succeed? | `ActivityStatusValue` |
| What else did the caller do? | `kql/05-caller-timeline.kql` |
| Containment and classification | Remove the assignment, then label it true positive, benign positive or false positive |

### Step 17: Sentinel as a Concept

![S35 Demo workspace](screenshots/part-07-logging-kql-alerting/S35-part7-demo-workspace-signinlogs.png)

*Sign-in KQL on Microsoft's demo workspace*

Microsoft Sentinel **collects** data through connectors, **detects** with analytics rules, **investigates** through incidents and hunting, and **responds** with automation. I did each of these steps by hand in Steps 14 to 16. Exporting sign-in logs to a workspace needs Entra ID P1 or P2, so I practised sign-in queries on Microsoft's Log Analytics demo environment instead.

---

## Phase 6: PowerShell Administration

### Step 18: Installing PowerShell and the Modules

| PowerShell installation | Module installation | Modules installed |
|:---:|:---:|:---:|
| ![P07 PowerShell installation](screenshots/part-04b-powershell/P07-part4b-homebrew-install-powershell.png) | ![P08 Module installation](screenshots/part-04b-powershell/P08-part4b-az-modules-installing.png) | ![P09 Modules installed](screenshots/part-04b-powershell/P09-part4b-modules-installed.png) |
| *PowerShell installed with Homebrew* | *Az dependency packages installing* | *Az and Microsoft.Graph modules installed* |

PowerShell 7 runs natively on Apple Silicon. I installed it with Homebrew, then the **Az** module for Azure resources and the **Microsoft.Graph** module for Entra ID.

```bash
brew install --cask powershell
```

```powershell
Install-Module Az -Scope CurrentUser -Repository PSGallery
Install-Module Microsoft.Graph -Scope CurrentUser
```

### Step 19: Authenticating

| Graph sign-in | Active sessions |
|:---:|:---:|
| ![P10 Graph sign-in](screenshots/part-04b-powershell/P10-part4b-connect-mggraph.png) | ![P01 Active sessions](screenshots/part-04b-powershell/P01-part4b-contexts-connected.png) |
| *Connect-MgGraph with the requested scopes* | *Get-AzContext and Get-MgContext confirm both sessions* |

I connected Graph with the minimum scopes (`User.ReadWrite.All`, `Group.ReadWrite.All`) and checked both sessions.

### Step 20: Identities and Role Assignment

| Identity created | Role assignments |
|:---:|:---:|
| ![P02 Identity created](screenshots/part-04b-powershell/P02-part4b-user-and-group-created.png) | ![P03 Role assignments](screenshots/part-04b-powershell/P03-part4b-role-assignment-table.png) |
| *dave.test created with Microsoft Graph* | *Reader assigned and listed with PowerShell* |

With Microsoft Graph I created a test user, `dave.test`, and a group. Then I assigned the Reader role at resource group scope and listed the assignment.

### Step 21: Auditing and Reading Logs

| NSG audit | Policy state | Activity status |
|:---:|:---:|:---:|
| ![P04 NSG audit](screenshots/part-04b-powershell/P04-part4b-nsg-open-rule-finding.png) | ![P05 Policy state](screenshots/part-04b-powershell/P05-part4b-policy-state-noncompliant.png) | ![P06 Activity status](screenshots/part-04b-powershell/P06-part4b-kql-from-powershell.png) |
| *Inbound rule open to the internet found* | *Policy state with the resource ID (redacted)* | *ActivityStatusValue Success for the role assignment* |

PowerShell found the NSG rule open to the internet, read the Azure Policy compliance state and queried the Activity log, so the same checks from the portal can be repeated from a script. Attackers also use PowerShell (**T1059.001** in MITRE ATT&CK), but every action still appears in the Activity log with the identity that ran it.

Files: [`scripts/powershell/`](scripts/powershell/)

| Task | Azure CLI | PowerShell |
|---|---|---|
| Assign a role | `az role assignment create` | `New-AzRoleAssignment` |
| Policy compliance | `az policy state list` | `Get-AzPolicyState` |
| Create an Entra user | `az ad user create` | `New-MgUser` |

---

## Phase 7: MITRE ATT&CK

### Step 22: Mapping the Lab to ATT&CK

| ATT&CK technique | Tagged alert |
|:---:|:---:|
| ![S36 ATT&CK technique](screenshots/part-07b-mitre-attack/S36-part7b-attack-technique-t1110.png) | ![S37 Tagged alert](screenshots/part-07b-mitre-attack/S37-part7b-alert-description-attack-tag.png) |
| *T1110 Brute Force: mitigations and detection* | *Alert description carries the ATT&CK technique* |

![S38 Navigator layer](screenshots/part-07b-mitre-attack/S38-part7b-navigator-layer.png)

*ATT&CK Navigator layer with the techniques covered by the lab*

MITRE ATT&CK is a public catalogue of how real attackers work. A **tactic** is the goal at a stage (for example Credential Access) and a **technique** is the method (for example Brute Force, T1110). I mapped each risk in this lab to a technique, a way to prevent it and a way to detect it, and tagged my alert with the technique ID.

| Lab activity | Tactic | Technique | Prevent with | Detect with |
|---|---|---|---|---|
| Repeated wrong passwords | Credential Access | T1110 Brute Force | MFA, smart lockout | Sign-in logs |
| Stolen valid password used | Initial Access, Persistence | T1078.004 Cloud Accounts | Security defaults, Conditional Access design | Sign-in logs |
| Attacker adds a role assignment | Persistence, Privilege Escalation | T1098.003 Additional Cloud Roles | Least-privilege RBAC | Activity log KQL, e-mail alert |
| SSH open to Any | Initial Access | T1133 External Remote Services | Restrict NSG sources, Azure Policy | Custom policy audit |
| Unapproved region | Defense Evasion | T1535 Unused/Unsupported Cloud Regions | Allowed locations policy | Policy deny in Activity log |
| Secret committed to Git | Credential Access | T1552.001 Credentials In Files | Secret variables, secret scanning | Failed gitleaks step |
| Tampered pipeline | Initial Access | T1195 Supply Chain Compromise | Branch policies, build validation | Azure DevOps audit log |
| Diagnostic settings deleted | Defense Evasion | T1562.008 Disable Cloud Logs | Azure Policy, locks | Activity log |
| Script runs with stolen credentials | Execution | T1059.001 PowerShell | Least privilege, MFA | Activity log by Caller |

The misconfigurations chain into one realistic attack, and each control breaks one link: SSH exposed (T1133), password guessing (T1110), valid account (T1078.004), extra role (T1098.003), unmonitored region (T1535), logs disabled (T1562.008).

---

## Phase 8: DevSecOps with Azure DevOps

### Step 23: Branch Protection

| Branch policy | Direct push blocked |
|:---:|:---:|
| ![S40 Branch policy](screenshots/part-08-azure-devops/S40-part8-branch-policy-saved.png) | ![S41 Direct push blocked](screenshots/part-08-azure-devops/S41-part8-push-to-main-blocked.png) |
| *Branch policies on main* | *remote rejected: a direct push to main is refused* |

`main` requires a reviewer, resolved comments and a passing build. I tried to push directly to `main` and the push was rejected, so every change has to go through a pull request.

### Step 24: Secrets and Service Connection

| Library variable group | Service connection |
|:---:|:---:|
| ![S42 Library variable group](screenshots/part-08-azure-devops/S42-part8-secret-variable-locked.png) | ![S43 Service connection](screenshots/part-08-azure-devops/S43-part8-service-connection-scope.png) |
| *Library variable group with a locked secret* | *Service connection scoped to the resource group* |

Secrets are stored as locked pipeline variables, never in the repository, so the value stays hidden. The Azure service connection uses **workload identity federation**, so there is no stored password, and it is scoped to the resource group instead of the subscription.

### Step 25: Self-Hosted Agent and Secret-Scanning Pipeline

| Self-hosted agent | Pipeline: secret found | Pipeline: clean |
|:---:|:---:|:---:|
| ![S44 Self-hosted agent](screenshots/part-08-azure-devops/S44-part8-agent-online.png) | ![S45 Pipeline: secret found](screenshots/part-08-azure-devops/S45-part8-pipeline-fails-on-secret.png) | ![S46 Pipeline: clean](screenshots/part-08-azure-devops/S46-part8-pipeline-succeeds.png) |
| *Mac agent online in the Default pool* | *Scan fails on a planted fake token* | *Scan passes after the token is removed* |

The pipeline runs on a self-hosted agent on my Mac and scans the repository with gitleaks. To prove it works, I planted a fake token and the scan failed. After I removed it, the scan passed.

```yaml
pool:
  name: Default
steps:
  - checkout: self
  - script: |
      export PATH="/opt/homebrew/bin:$PATH"
      gitleaks detect --source . --no-git --verbose
    displayName: Scan repository for hard-coded secrets
```

Files: [`pipelines/azure-pipelines.yml`](pipelines/azure-pipelines.yml)

### Step 26: Permissions

![S47 Reader permissions](screenshots/part-08-azure-devops/S47-part8-reader-denied-push.png)

*A Reader cannot push to the repository*

A user in the **Readers** group can view the repository but not push. The organisation is connected to Entra ID, so security defaults and MFA also protect Azure DevOps sign-ins.

---

## Phase 9: Compliance and Clean Up

### Step 27: Compliance Portals

![S48 Compliance portals](screenshots/part-09-compliance/S48-part9-compliance-portals.png)

*Service Trust Portal and Microsoft Purview*

The **Service Trust Portal** publishes audit reports for Microsoft cloud services, for example the ISO 27001 report for Azure. **Microsoft Purview** covers Compliance Manager, sensitivity labels, data loss prevention, data lifecycle management and eDiscovery. I reviewed both read-only.

### Step 28: Teardown

![S49 Teardown](screenshots/part-11-cleanup/S49-part11-cleanup-rg-gone.png)

*Resource group removed*

I removed everything the lab created. The script deletes the diagnostic setting, the workspace, the resource group and the custom policy and role. The rest I removed by hand:
* the test users, groups and the app registration for the service connection in Entra ID
* the service connection and project in Azure DevOps, and every personal access token
* the self-hosted agent, with `./config.sh remove`

Files: [`scripts/99-cleanup.sh`](scripts/99-cleanup.sh)

---

## Lessons Learned
1. **Security defaults cannot exclude anyone:** I registered two sign-in methods for my own admin account first, so enabling them could not lock me out.
2. **Resource provider registration:** a new subscription has to register Microsoft.Network before network resources can be created.
3. **Delays are normal:** role changes took a few minutes to apply, a first policy evaluation took 15 to 30 minutes (a manual scan helps), and the first log data took 10 to 30 minutes to arrive.
4. **A new tenant has no score yet:** the Identity Secure Score showed N/A until it had been calculated.
5. **Licences set the limits:** Conditional Access, Identity Protection, PIM and Sentinel could be designed and explained, but not deployed, and sign-in log export needs P1 or P2.
6. **Test with actions that must fail:** every role was proven by a denied action, which is stronger evidence than a screenshot of a setting.
7. **Clean up fully:** deleting a workspace keeps it for 14 days unless you force it, and identities, tokens and service connections live outside the resource group.

If I repeated the lab with a higher licence, I would:
* deploy the Conditional Access design in report-only mode first
* add Sentinel analytics rules for the KQL queries I wrote
* move the pipeline secrets to Azure Key Vault with RBAC
* describe the environment as code (Bicep or Terraform)

---

## Security Notes
* The whole lab ran in one resource group (`rg-sc900-lab`), which was deleted afterwards.
* Test identities were removed, personal access tokens were revoked and the agent was unregistered.
* Only a fake token was used to test secret scanning. No real credentials are stored in this repository.
* Conditional Access policies should start in report-only mode and always exclude an emergency account.
* Tenant IDs, subscription IDs, e-mail addresses, public IP addresses and my name are redacted in the screenshots.
* `tools/install-hooks.sh` installs a Git hook that blocks secrets, Azure IDs and tenant e-mail addresses from being committed.
