# Azure Security Lab: Identity, Access, Detection and DevSecOps
I built this lab to learn how a company's Microsoft Azure environment is secured and monitored. It runs in an Azure subscription with a Microsoft Entra ID tenant. It covers identity protection, least-privilege access, finding and fixing risky settings with Azure Policy, logging and alerting with KQL, MITRE ATT&CK mapping and a DevSecOps pipeline. After building each control, I tested it by trying actions that should fail and by checking what showed up in the logs.

<p align="center">
<img width="530" height="629" src="https://github.com/user-attachments/assets/7cf14b79-a468-429a-8a2b-df090d473caa" /></p>
<p align="center"><em>The architecture. Everything shown was deployed, except Conditional Access, Identity Protection, PIM and Microsoft Sentinel. They need a higher licence, so I designed, reviewed or reproduced them by hand.</em></p>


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
| <img src="https://github.com/user-attachments/assets/00e5eccd-60b3-44b6-8ca6-58fc4f7b64ce" /> | <img src="https://github.com/user-attachments/assets/ee26a299-e03b-48d9-ba4b-1224617195ce" /> |
| *Tenant name and Entra ID licence tier* | *Subscription and the tenant it belongs to* |

<img src="https://github.com/user-attachments/assets/9ccddeae-3756-4a7f-934c-20806ff2adf4" width="500" />

*Resource group overview with its region*

I recorded the tenant and its licence (Entra ID Free), then the subscription and the tenant it belongs to. The licence decides which security features are available, so everything else depends on it. I created a resource group called `rg-sc900-lab` to keep everything in the project in one place. When the lab was finished, I could delete the whole group at once.

```bash
az group create --name "$RG" --location "$LOC"
```

### Step 2: Users and Groups

| Test users | Security groups |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/8acc543c-ba5a-40fc-bf58-771e02e9da3d" /> | <img src="https://github.com/user-attachments/assets/cc929e72-e85e-42b2-8e54-967e44f26f0e" /> |
| *User list with all the 3 test users* | *Members of the three security groups* |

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
| <img src="https://github.com/user-attachments/assets/66a166a4-493f-433b-b779-a1bdb3deeb32" /> | <img src="https://github.com/user-attachments/assets/aad95c4a-abdd-415e-9f9c-0fb9ae3b49ca" /> | <img src="https://github.com/user-attachments/assets/89d065e6-3645-4a52-9e0a-487133e92da2" /> |
| *Security defaults set to Enabled* | *Carol's account and her Security info page* | *Carol's authentication details: success*

Security defaults are Microsoft's baseline identity policy. They make every user register for MFA, require MFA for administrators and privileged actions, and block old sign-in methods that cannot do MFA. They cannot exclude any account, so I first registered two sign-in methods for my own admin account to avoid locking myself out.

Then Carol signed in, was prompted to register Microsoft Authenticator, and the Entra sign-in log confirmed that her authentication succeeded.

### Step 4: Self-Service Password Reset and Identity Secure Score

| Self-service password reset | Identity Secure Score before| Identity Secure Score after|
|:---:|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/0a735082-9c81-4641-8895-11650c09c65c" width="500"/> | <img src="https://github.com/user-attachments/assets/9da51953-ef39-4b62-9e89-b2636766f336" width="500"/> | <img src="https://github.com/user-attachments/assets/7815f5b9-3ee4-4138-8d21-55a062d963ee"  width="500"/>
| *Password reset properties with SSPR enabled* | *_N/A: the tenant was new and the score had not been calculated yet_* | *_Score after the assesment had completed_* |

I enabled self-service password reset, so users can recover access without a help-desk ticket while still being verified. When I first opened the Identity Secure Score it showed **N/A**, because the tenant had only just been created. Once the assessment had completed, the score was calculated and the recommended improvement actions appeared. The score measures how closely an identity configuration follows Microsoft's best practice, and it reflects controls I had enabled such as security defaults and MFA.

### Step 5: Identity Protection (Reviewed)

<img src="https://github.com/user-attachments/assets/68e57fd8-e1b3-45cc-8bd9-445352dba282" width="500"/>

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

<img src="https://github.com/user-attachments/assets/5153e6ff-cddf-4f5a-86c5-41f7a017d5a5" width="500"/>

*Microsoft.Network resource provider registered on the subscription*

A new subscription has to register the **Microsoft.Network** resource provider before network resources can be created. This is a one-time step and I did it before creating the first network security group.

### Step 7: Built-in Role at Resource Group Scope

| Role assignment | Access denied (built-in role) |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/f20c71a5-e14e-4f05-a1e7-0c771e55a48a" /> | <img src="https://github.com/user-attachments/assets/8bcd0ce4-a015-44db-b2c1-067b967fb0c3" /> |
| *Bob.reader is the principal with the Reader role* | *Creating a network security group fails for Bob* |

I gave `bob.reader` the **Reader** role on the resource group only, not on the whole subscription. When Bob tried to create a network security group, it failed with an authorisation error. That refusal is the proof that his access is limited correctly.

```bash
az role assignment create --assignee "$BOB" --role "Reader" \
  --scope "/subscriptions/$SUB/resourceGroups/$RG"
```

Files: [`scripts/02-rbac.sh`](scripts/02-rbac.sh)

### Step 8: Custom Role

| Custom role assignment | Access denied (custom role) |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/645e030b-bcdd-4a86-9380-d309f2bd85c9" /> | <img src="https://github.com/user-attachments/assets/7d15a0e1-7e11-4714-9976-7d3f2fd40486" /> |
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

| Conditional Access licence |
|:---:|
| <img src="https://github.com/user-attachments/assets/f2f4ff50-8cbc-479f-a379-63f73dfe2225" width="500" /> |
| *Conditional Access needs Entra ID P1* |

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
| <img src="https://github.com/user-attachments/assets/143a2e44-3e5c-49b7-b373-30c5aff5bdf2" /> | <img src="https://github.com/user-attachments/assets/15cfa5fa-52cb-4efd-895d-29e0679f3d0d" /> | <img src="https://github.com/user-attachments/assets/c0603b62-9fa8-4108-a87f-bd316e1daffb" /> |
| *Foundational CSPM on, workload plans off* | *Overview with Secure Score and recommendations* | *Recommendations blade* |

Defender for Cloud scores the security posture of the subscription and lists recommendations. I used the Foundational CSPM plan and left the workload-protection plans off, to keep the scope on posture management. Azure Advisor adds its own security recommendations.

### Step 11: Creating a Misconfiguration

<img src="https://github.com/user-attachments/assets/82b50b05-1186-470e-b395-8a59855a4924" />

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
| <img src="https://github.com/user-attachments/assets/101e90f9-cd9f-40b1-9bac-5041b18ba7ae" /> | <img src="https://github.com/user-attachments/assets/989c0a95-c795-4db5-835a-af39348a3599" /> |
| *Inbound rules: allow-ssh-any with source Any* | *Rule restricted to a single source IP (redacted)* |
| <img src="https://github.com/user-attachments/assets/560769ca-ebc5-4615-bb55-d895785829fb" /> | <img src="https://github.com/user-attachments/assets/d67f1f48-8dcf-4286-9d02-70c80235719d" /> |
| *Policy flags the NSG as non-compliant* | *NSG reported as compliant after remediation* |

I wrote a custom Azure Policy that audits NSG rules allowing management ports (22, 3389) from the internet. It flagged `nsg-weak` as non-compliant. I then restricted the rule to a single IP address and re-ran the evaluation, and the NSG became compliant.

Files: [`policies/nsg-open-ports.json`](policies/nsg-open-ports.json), [`scripts/03-weak-nsg-and-policy.sh`](scripts/03-weak-nsg-and-policy.sh), [`scripts/03b-fix-nsg.sh`](scripts/03b-fix-nsg.sh)

### Step 13: Guardrail with Allowed Locations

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

| Activity log | Log export |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/83b52732-ba12-4b0e-a8a5-53a8302f0526" /> | <img src="https://github.com/user-attachments/assets/af796eca-bce6-4e5c-bef5-e955c43f1267" /> |
| *Activity log filtered to the lab* | *Activity log exported to the workspace* |

| Log streaming | Data in the workspace |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/f3170569-e2c3-4376-8466-d6ad14358ef4" /> | <img src="https://github.com/user-attachments/assets/9627e4d2-04e9-41d6-b112-a372a7ef1036" /> |
| *Azure Activity data streaming live* | *Activity data now available in the workspace* |

The portal keeps 90 days of Activity log history. I sent it to a Log Analytics workspace with a 0.1 GB daily ingestion cap and 30-day retention, using a diagnostic setting on the subscription. Then I confirmed that data was streaming in.

```bash
az monitor log-analytics workspace create --resource-group "$RG" --workspace-name "$LAW" \
  --location "$LOC" --sku PerGB2018 --retention-time 30 --quota 0.1
```

Files: [`scripts/04-log-analytics.sh`](scripts/04-log-analytics.sh)

### Step 15: Investigating with KQL

| KQL: role assignments |
|:---:|
| <img src="https://github.com/user-attachments/assets/6445afb7-4faf-4aa8-b0fa-ab1054a9e443" width="500" /> |
| *Query: who changed role assignments* |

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
| <img src="https://github.com/user-attachments/assets/f355db9d-a771-4927-916b-ebdd1015b62e" /> | <img src="https://github.com/user-attachments/assets/24417ff4-c045-4d00-89a9-bc005c5071c1" /> |
| *Activity log alert that notifies my e-mail address* | *Confirmation: added to the action group ag-sc900* |
| <img src="https://github.com/user-attachments/assets/80c88469-9d9a-4832-9556-04e0dda1ca63" /> | <img src="https://github.com/user-attachments/assets/c3c4fa7d-0ae1-44d6-9f72-596636e067b1" /> |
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

Microsoft Sentinel **collects** data through connectors, **detects** with analytics rules, **investigates** through incidents and hunting, and **responds** with automation. I did each of these steps by hand in Steps 14 to 16. Exporting sign-in logs to a workspace needs Entra ID P1 or P2, so I practised sign-in queries on Microsoft's Log Analytics demo environment instead.

---

## Phase 6: PowerShell Administration

### Step 18: Installing PowerShell and the Modules

| PowerShell installation | Module installation | Modules installed |
|:---:|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/40ff42b4-b85f-48b5-8c3c-ce6cfc178e26" /> | <img src="https://github.com/user-attachments/assets/7a1acb8b-2b55-457c-8cf1-024498e1a60b" /> | <img src="https://github.com/user-attachments/assets/3a6fa91b-a1b1-440d-a001-1d2becca2e0c" /> |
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
| <img src="https://github.com/user-attachments/assets/a72f2636-f83e-4d95-bad4-6f72d67cadf6" /> | <img src="https://github.com/user-attachments/assets/08fea99b-8bb9-4ca6-98ad-7de60c8a82c3" /> |
| *Connect-MgGraph with the requested scopes* | *Get-AzContext and Get-MgContext confirm both sessions* |

I connected Graph with the minimum scopes (`User.ReadWrite.All`, `Group.ReadWrite.All`) and checked both sessions.

### Step 20: Identities and Role Assignment

| Identity created | 
|:---:|
| <img src="https://github.com/user-attachments/assets/0d14ba52-c61b-4b29-9ca0-130950dc66aa" width="500"/> |
| *dave.test created with Microsoft Graph* |

With Microsoft Graph I created a test user, `dave.test`, and a group. Then I assigned the Reader role at resource group scope and listed the assignment.

### Step 21: Auditing and Reading Logs

| Policy state | Activity status |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/db13b534-aba2-4c5e-b579-3779fd6b7ef0" /> | <img src="https://github.com/user-attachments/assets/2c7dac28-7117-470e-93b0-55f7be2b0c1e" /> |
| *Policy state with the resource ID (redacted)* | *ActivityStatusValue Success for the role assignment* |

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

MITRE ATT&CK is a public catalogue of how real attackers work. A **tactic** is the goal at a stage (for example Credential Access) and a **technique** is the method (for example Brute Force, T1110). I mapped each risk in this lab to a technique, a way to prevent it and a way to detect it, and tagged my alert with the technique ID.

| Branch policy | Direct push blocked | Pull request completed |
|:---:|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/3ce58ce1-d7f5-419f-9cae-1f19b9796e8e" /> | <img src="https://github.com/user-attachments/assets/f91c2330-fcac-4d38-a504-9efd957cdda2" /> | <img src="https://github.com/user-attachments/assets/5a61dffc-7f43-4e5c-8472-6404148a477a" /> |
| *Branch policies on main* | *remote rejected: a direct push to main is refused* | *Pull request completed through the branch policy* |

The misconfigurations chain into one realistic attack, and each control breaks one link: SSH exposed (T1133), password guessing (T1110), valid account (T1078.004), extra role (T1098.003), unmonitored region (T1535), logs disabled (T1562.008).

---

## Phase 8: DevSecOps with Azure DevOps

### Step 23: Branch Protection

| Branch policy | Direct push blocked |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/3ce58ce1-d7f5-419f-9cae-1f19b9796e8e"  width="500"/> | <img src="https://github.com/user-attachments/assets/f91c2330-fcac-4d38-a504-9efd957cdda2" width="600"/> | <img src="https://github.com/user-attachments/assets/5a61dffc-7f43-4e5c-8472-6404148a477a" />

| *Branch policies on main* | *remote rejected: a direct push to main is refused* | *Pull request completed through the branch policy*

`main` requires a reviewer, resolved comments and a passing build. I tried to push directly to `main` and the push was rejected, so every change has to go through a pull request.

### Step 24: Secrets and Service Connection

Secrets are stored as locked pipeline variables, never in the repository, so the value stays hidden. The Azure service connection uses **workload identity federation**, so there is no stored password, and it is scoped to the resource group instead of the subscription.

### Step 25: Self-Hosted Agent and Secret-Scanning Pipeline

| Pipeline file | Agent |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/598f7727-c5bf-42e7-89de-8b38c8ec6bf6" /> | <img src="https://github.com/user-attachments/assets/41d7aa9a-3d74-490f-832e-05aef18e2163" /> |
| *azure-pipelines.yml created from Bash* | *Default pool: the agent is online and listening for jobs* |

| Gitleaks FAILED | Gitleaks SUCCESS |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/58056475-94c0-47ef-b267-7f7e375ae469" /> | <img src="https://github.com/user-attachments/assets/d6dac2c5-e9dc-488d-86b0-5398aa795003" /> |
| *Gitleaks fails on a planted fake token* | *Gitleaks passes after the token is removed* |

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

A user in the **Readers** group can view the repository but not push. The organisation is connected to Entra ID, so security defaults and MFA also protect Azure DevOps sign-ins.

---

## Phase 9: Compliance and Clean Up

### Step 27: Compliance Portals

| Service Trust Portal (ISO certificate) | Microsoft Purview |
|:---:|:---:|
| <img  src="https://github.com/user-attachments/assets/d78c8bd6-0d84-4ec0-9662-129f6a202725" width="430"/> | <img src="https://github.com/user-attachments/assets/3db46614-6325-4312-983b-513a16688150" width="500"/> |
| *Azure and Dynamics 365 online services: ISO/IEC 27001 and 27701 certificate* | *Purview overview* |

Under the cloud shared responsibility model, Microsoft secures the underlying infrastructure while the customer configures data and identity controls. In the **Service Trust Portal** I found the certificate for Azure and Dynamics 365 online services. It shows that an independent auditor has verified the services against **ISO/IEC 27001** (information security management) and **ISO/IEC 27701** (privacy information management). I also reviewed **Microsoft Purview**, which brings together Compliance Manager (compliance score), sensitivity labels, data loss prevention, data lifecycle management and eDiscovery. I reviewed both read-only.

### Step 28: Teardown

| Activity log after the lab | KQL after the lab | Subscription cost |
|:---:|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/a9de0c37-ff6b-4e61-be5e-682e2e05db43" /> | <img src="https://github.com/user-attachments/assets/5790bc6d-a29d-4371-bef0-fa4d8134d604" /> | <img src="https://github.com/user-attachments/assets/53f78aff-31b1-49fb-a28e-e8edf7c0d308" /> |
| *Activity log after the lab* | *KQL query after the lab* | *Cost analysis for the subscription* |

After finishing the lab I reviewed the Activity log and ran my KQL query once more. Together they show the audit trail of what I created, changed and deleted during the project. Finally, I opened Cost Management for the subscription. The total cost of the whole lab was **0.52 SEK (about $0.03)**.

I removed everything the lab created. The script deletes the diagnostic setting, the workspace, the resource group and the custom policy and role. The rest I removed by hand:
* the test users, groups and the app registration for the service connection in Entra ID
* the service connection and project in Azure DevOps, and every personal access token
* the self-hosted agent, with `./config.sh remove`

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
