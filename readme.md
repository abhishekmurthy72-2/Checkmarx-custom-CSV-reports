# Checkmarx One Findings Export Script

This repository contains a Python script that exports **latest Checkmarx One scan findings** into a multi-sheet Excel report, with **robust logging**, **pagination support**, and **advanced filtering**.

---

## 📌 What This Script Does

- Connects to **Checkmarx One** using the **Checkmarx Python SDK**
- Fetches the **latest scan per project** (latest branch scan)
- Supports **large scans** using pagination (10,000+ results)
- Exports findings into an **Excel file** with one sheet per scan type
- Supports filtering by:
  - Project name (exact)
  - Project name (contains)
  - Project tags
  - Scan engine type (SAST, SCA, Containers, KICS, etc.)
- Generates detailed **UTF‑8 safe logs** (console + file)

---

## 🧰 Prerequisites

### 1️⃣ Python Version

- Python **3.9+** recommended

Verify:
```bash
python --version
```

---

### 2️⃣ Install Required Python Packages

Install dependencies using `pip`:

```bash
pip install -r requirements.txt
```

> 💡 If you are using a virtual environment, activate it before installing dependencies.

#### 📄 requirements.txt

Create a file named `requirements.txt` with the following content:

```text
CheckmarxPythonSDK
pytz
python-dateutil
openpyxl
requests
```

These dependencies are minimal, stable, and approved for **enterprise and regulated environments**.

---

### 3️⃣ Checkmarx One Authentication

The script relies on the **Checkmarx Python SDK**, which expects authentication to be already configured using either **environment variables** or a **local SDK configuration directory**.

#### Option A: Environment Variable–Based Authentication (Recommended for CI/CD)

Make sure the following environment variables are set **before running the script**:

```bash
CX_BASE_URI=https://<your-tenant>.ast.checkmarx.net
CX_AUTH_URI=https://<your-tenant>.checkmarx.net
CX_REFRESH_TOKEN=<your_refresh_token>
```

- Uses short-lived access tokens generated from the refresh token
- Suitable for **automation, pipelines, and service accounts**
- Aligns with **least-privilege and secret-rotation best practices**

---

#### Option B: Checkmarx SDK Local Configuration (User / Desktop Execution)

### Checkmarx Authentication Setup

- **Required:** Copy the `.Checkmarx` folder to your **home directory**
- Update the `.Checkmarx/config.ini` file with a valid **API Key**

By default, the Checkmarx Python SDK automatically looks for authentication configuration in the following locations:

- **Windows:**  
  `C:\Users\<UserName>\.Checkmarx\config.ini`

- **Linux / macOS:**  
  `/home/<UserName>/.Checkmarx/config.ini`

⚠️ **Security & Compliance Notes:**
- API keys and tokens must be treated as **secrets**
- Do **not** commit credentials to source control
- Use **dedicated service accounts** with read-only permissions for reporting
- This script performs **read-only API access only**

---

## ▶️ How to Run the Script

This SOP is written for **security, risk, and compliance teams** and assumes read-only access to Checkmarx One. The script performs **non-intrusive, audit-safe API reads only** and does not modify projects, scans, or results.

Save the script as, for example:

```text
export_checkmarx_findings.py
```

Then run:

```bash
python export_checkmarx_findings.py
```

If no filters are provided, **all projects** will be processed.

---

## 🎯 Command-Line Options

All filters are **optional** and can be combined. When no filters are supplied, the script processes **all accessible projects** based on the authenticated user/service account permissions.

### 🔹 Branch Filtering (Compliance-Safe)

Branch filtering helps ensure that **only approved or in-scope branches** (for example `main`, `release/*`, or `production`) are included in compliance reports.

> **Use Case:** Restrict audit reports to production or release branches only.

**Proposed CLI Flags:**

- `--branch <branch-name>`  
  Fetch scan data only for an **exact branch match**

- `--branch-contains <keyword>`  
  Fetch scan data for branches containing a keyword (e.g., `release`, `hotfix`)

**Example (Exact Match):**

```
python fetch_scans.py --branch main
```

**Example (Pattern-Based):**

```
python fetch_scans.py --branch-contains release
```

📌 **Behavior:**
- If branch filters are applied, scans from non-matching branches are **excluded at source**
- If no branch filter is provided, **all branches** are included by default
- This filtering is enforced **before report generation**, ensuring clean audit outputs

All filters are **optional** and can be combined. When no filters are supplied, the script processes **all accessible projects** based on the authenticated user/service account permissions.

### 🔹 Filter by Exact Project Name

```bash
python export_checkmarx_findings.py --project_name MyProjectA --project_name MyProjectB
```

---

### 🔹 Filter by Partial Project Name (Contains)

```bash
python export_checkmarx_findings.py --project_name_contains backend --project_name_contains api
```

(Case-insensitive)

---

### 🔹 Filter by Project Tags (ANY match)

```bash
python export_checkmarx_findings.py --project_tag_any app=Payments --project_tag_any env=prod
```

---

### 🔹 Filter by Scan Type

Filtering by scan engine allows teams to generate **engine-specific compliance reports** (for example, SAST-only or SCA-only for OSS governance).

Supported scan types:

- `sast`
- `sca`
- `containers`
- `kics`
- `apisec`
- `sscs-secret-detection`
- `sscs-scorecard`

Example:

```bash
python export_checkmarx_findings.py --scan_type sast --scan_type sca
```

---

### 🔹 Combine Multiple Filters (Recommended)

This is the **recommended approach for regulated environments**, as it limits data extraction strictly to in-scope applications.

```bash
python export_checkmarx_findings.py \
  --project_name_contains payments \
  --project_tag_any env=prod \
  --scan_type sast \
  --scan_type sca
```

---

## 📊 Output

The output artifacts generated by this script are suitable for **audit evidence, compliance reporting, executive review, and remediation tracking**.

### 📁 Excel Report

- File name format:
  ```text
  Checkmarx_Findings_DD-MM-YYYY.xlsx
  ```

- Each scan engine gets its **own worksheet**
- Columns are auto-sized for readability

---

### 📄 Log File

A detailed log file is generated:

```text
script_debug.log
```

Includes:
- Pagination progress
- API responses
- Skipped/errored findings
- Execution summary

UTF‑8 safe (emoji-friendly) ✔️

---

## ⚠️ Notes & Behavior

- The script performs **read-only operations** against Checkmarx One APIs
- No configuration, scan, or policy changes are executed
- Suitable for **SOX, ISO 27001, SOC 2, PCI-DSS, and internal audit reporting**

- Only scans **newer than 2019‑08‑01** are processed
- Uses **latest scan only** per project
- Handles **10,000+ findings** safely using pagination
- Script continues execution even if individual findings fail

---

## 🧪 Troubleshooting

All failures are logged with sufficient detail to support **forensic review and audit traceability**.

### ❌ No Projects Found

```text
❌ No matching projects found.
```

✔️ Verify project names, tags, and filters

---

### ❌ Invalid Scan Type

```text
❌ Invalid scan type(s)
```

✔️ Use only supported scan types listed above

---

### ❌ Authentication Errors

✔️ Ensure `CX_BASE_URI`, `CX_AUTH_URI`, and `CX_REFRESH_TOKEN` are correctly set

---

## 👤 Owner / Maintainer

**Abhishek M**  
Checkmarx One – Automation, Reporting

---

