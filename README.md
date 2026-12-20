# PrivGuard RealTime Personal Data Exposure Checker and PrePublish Privacy Firewall

A stateful context aware privacy firewall that intercepts social media posts before publication detecting direct PII leaks matching against a local Profile Vault and preventing cross post data correlation

## Problem Statement and Motivation

Every day users unintentionally leak Personally Identifiable Information PII and behavioral clues across social media posts bios and public updates While sharing a single harmless detail such as a city or college seems low risk in isolation attackers correlate fragmented clues across multiple posts to execute targeted spear phishing social engineering identity theft or physical security threats such as knowing when a residence is unattended

### Why Existing Tools Fall Short
1 Manual Copy Paste Friction Passive scanners require users to manually copy drafts into a separate tool which fails in the moment of impulse right before hitting Publish
2 Stateless Blindness Standard regex checkers evaluate a single text block in isolation without remembering what the user has already exposed in previous posts
3 Alert Fatigue Rigid blockers repeatedly flag information a user intentionally wants public eg a public contact email or university affiliation training users to ignore security warnings altogether

## Our Solution PrivGuard

PrivGuard embeds a Pre Publish Privacy Interceptor directly into the posting workflow backed by a local Profile Vault and Cumulative Exposure Memory

Instead of merely scanning static text PrivGuard evaluates every draft post against
* Direct PII Patterns phone numbers email addresses government ID formats API keys or secrets
* The User Private Profile Vault saved home address date of birth personal phone or email city organization
* Past Exposed Clues Cross Post Correlation detecting when a new post combines dangerously with earlier public posts eg previously exposed city plus new travel or empty home update
* The Remembered Allowlist suppressing repeat alerts on intentionally shared public details while still tracking cumulative exposure

## Core Features and User Controls

### 1 Hybrid Detection Pipeline Deterministic Rules plus Generative AI
* Rule and Regex Engine Works offline out of the box with zero latency to catch Indian or international phone numbers emails 12 digit ID or PAN patterns exposed API secrets and exact or case insensitive matches against the user Profile Vault
* AI Contextual Reasoning Optional Gemini Integration When a Gemini API key is supplied in the sidebar gemini 2 5 flash performs deep semantic inspection to uncover indirect leaks travel dates unattended home hints daily routines family or financial disclosures and cross post correlations

### 2 Three Action Human in the Loop Governance Remove Keep Remember
When an exposure is detected publication pauses and presents three clear choices

Action | Effect on Published Post | Effect on Privacy Memory | Ideal Use Case
Remove Redact and Post | Automatically masks sensitive spans PHONE REDACTED ADDRESS REDACTED before publishing | Keeps the sensitive item out of the public exposure log | Accidental oversharing of private contact details or home address
Keep Post Anyway | Publishes the original post with an Exposed audit badge | Logs leaked items into Past Exposed Clues and increments the Cumulative Exposure Meter | Intentional one time disclosure where future warnings should remain active
Remember Always Allow | Publishes the original post with a Remembered badge | Adds items to the Approved Public Info allowlist to eliminate repeat alerts on future posts while retaining awareness for high risk correlation checks | Public creator or student info eg college name or public work email

### 3 Real Time Cumulative Exposure Meter and Profile Vault
* Live sidebar progress meter tracking total active personal clues exposed across the user timeline
* Editable local Profile Vault and one click management to add or revoke Remembered items at any time

## Tech Stack

* Frontend and Interactive UI Python Streamlit
* Detection and Reasoning Python re Deterministic Regex and Vault Matching plus Google GenAI SDK gemini 2 5 flash
* State and Privacy Design In memory session state st session state user vault data and draft posts are processed in memory without persistent external storage

## Getting Started

### Prerequisites
* Python 3 10 or higher
* Optional A Google Gemini API key for LLM enhanced contextual analysis the app runs fully using its built in Hybrid Rule Engine even without an API key

### Installation and Local Setup

1 Clone the repository
  git clone https github com Reshwanth3357 personal data exposure checker git
  cd personal data exposure checker

2 Create and activate a virtual environment
  python m venv venv
  Windows PowerShell venv Scripts Activate ps1
  macOS or Linux source venv bin activate

3 Install dependencies
  pip install r requirements txt

4 Run the application
  streamlit run app py
  Open http localhost 8501 in your browser

## Built In Demo Scenarios

The interface includes 4 one click scenario presets to test every architectural path
1 Direct Phone plus Address Leak Demonstrates simultaneous regex detection and Profile Vault matching followed by one click auto redaction Remove
2 Intentional Share Remember Workflow Demonstrates approving an email address via Remember proving that subsequent posts containing that email publish seamlessly without alert fatigue
3 Cross Post Travel Correlation Demonstrates stateful memory by linking a new travel or empty home post with an earlier location post Lives in Vijayawada to flag physical security risk
4 Completely Safe Post Demonstrates zero friction publishing when no PII or contextual leaks are present

## Future Roadmap

* Browser Extension or Webhook SDK Port the pre publish interceptor into a lightweight browser extension manifest v3 for real time protection across X or Twitter LinkedIn and Instagram web composers
* Image and EXIF Metadata Scrubbing Scan uploaded photos for embedded GPS coordinates device serials and sensitive text via OCR before upload
* Encrypted Local Vault Persist user profile vaults and allowlists locally using AES 256 client side encryption

 ## Flowchart

```text
[ User Drafts Post ]
        |
        v
[ Clicks "Publish Post" ]
        |
        +---------------------------------------------+
        |                                             |
        v                                             v
[ Layer 1: Rule + Vault Scan ]          [ Layer 2: Gemini AI Scan ]
 (Regex, IDs, Profile Vault)            (Context, Travel, Cross-Post)
        |                                             |
        +----------------------+----------------------+
                               |
                               v
                  [ Any Risk or Correlation? ]
                     /                    \
                   No                      Yes
                   /                        \
                  v                          v
      [ Publish to Timeline ]      [ Pre-Publish Alert Modal ]
         (Clean Badge)             (Risk Score + Redacted Text)
                                     /          |          \
                                Remove        Keep       Remember
                                  |            |             |
                                  v            v             v
                          [ Redact & Post ] [ Log Leak ] [ Allowlist ]
                                  |            |             |
                                  +------------+-------------+
                                               |
                                               v
                                  [ Update Session State ]
                                 (Timeline + Exposure Meter)


## System Architecture

1 STATEFUL PRIVACY MEMORY LAYER
  Private Profile Vault Name Phone Email Address City DOB
  Past Exposed Clues Log Cumulative Timeline Footprint
  Remembered Allowlist User Approved Public Facts

2 USER DRAFTS POST AND CLICKS PUBLISH

3 HYBRID PRE PUBLISH ENGINE
  Layer A Deterministic Regex and Vault Matcher Instant Zero Leak
  Layer B Gemini LLM Contextual and Cross Post Correlation Analyzer

If Zero New Risk publishes directly to Live Timeline
If Exposure Detected triggers Pre Publish Modal with Risk Score 0 to 100 Correlation Alert Redacted Preview and Remove Keep Remember actions

+-------------------------------------------------------------------+
|                        STREAMLIT UI LAYER                         |
|  - Post Composer & 4 Quick Demo Buttons                           |
|  - Pre-Publish Alert Panel (Risk Score, Redaction Preview, Actions) |
|  - Live Social Timeline & Cumulative Exposure Meter               |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                     PRE-PUBLISH FIREWALL CORE                     |
|                                                                   |
|  +-----------------------------+  +-----------------------------+ |
|  |   Rule & Vault Matcher      |  |   Gemini Context Engine     | |
|  |   - Phone / Email / ID      |  |   - gemini-2.5-flash        | |
|  |   - Profile Vault Lookup    |  |   - Travel / Routine Cues   | |
|  |   - Instant Zero-Latency    |  |   - Cross-Post Correlation  | |
|  +--------------+--------------+  +--------------+--------------+ |
|                 |                                |                |
|                 +---------------+----------------+                |
|                                 |                                 |
|                                 v                                 |
|                 [ Risk Score + Findings + Redacted ]              |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                   SESSION STATE MEMORY (LOCAL)                    |
|  - profile_vault    (Name, Phone, Email, Address, City, DOB)     |
|  - exposed_history  (Past leaked clues for correlation)          |
|  - remembered_items (User-approved public items)                  |
|  - posts            (Published timeline history)                  |
+-------------------------------------------------------------------



## Author

Bagam Reshwanth
Built for the TCS Cybersecurity Hackathon Problem Statement Personal Data Exposure Checker
