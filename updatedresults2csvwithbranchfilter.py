###########################################
# ✅ Unified Logging: Console + File (UTF-8 Safe)
###########################################
import logging, sys, traceback, os

# ✅ Force UTF-8 on Windows terminal
if sys.platform.startswith("win"):
    try:
        os.system("chcp 65001 >nul")
        sys.stdout.reconfigure(encoding='utf-8')
    except:
        pass

logger = logging.getLogger()
logger.setLevel(logging.DEBUG)

formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")

# ✅ File log in UTF-8 (prevents emoji crash in file)
file_handler = logging.FileHandler("script_debug.log", encoding="utf-8")
file_handler.setFormatter(formatter)
file_handler.setLevel(logging.DEBUG)

# ✅ Stream handler for console
stream_handler = logging.StreamHandler(sys.stdout)
stream_handler.setFormatter(formatter)
stream_handler.setLevel(logging.DEBUG)

logger.addHandler(file_handler)
logger.addHandler(stream_handler)

# ✅ Safe print wrapper to avoid UnicodeEncodeError in console
def safe_print(*args, **kwargs):
    msg = " ".join(map(str, args))
    try:
        logger.info(msg)
    except UnicodeEncodeError:
        # remove emoji if terminal can't handle it
        clean = msg.encode("ascii", "ignore").decode()
        logger.info(clean)

print = safe_print  # Override print safely

# ✅ Capture uncaught exceptions
def handle_exception(exc_type, exc_value, exc_traceback):
    if exc_type is KeyboardInterrupt:
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return
    logger.error("Uncaught exception:", exc_info=(exc_type, exc_value, exc_traceback))

sys.excepthook = handle_exception

print("✅ Logging enabled (Terminal + script_debug.log)")
###########################################




from CheckmarxPythonSDK.CxOne import (
    get_sast_results_by_scan_id,
    get_a_list_of_projects,
    get_last_scan_info,
    get_branches,
    get_all_scanners_results_by_scan_id
)
 
import argparse
import pytz
import sys
import json
from datetime import datetime
from dateutil import parser
from openpyxl import Workbook
from openpyxl.utils import get_column_letter
from collections import defaultdict
 



# Parse arguments
arg_parser = argparse.ArgumentParser(description="Export Checkmarx findings to Excel")
arg_parser.add_argument("--project_name", action="append", help="Exact project name(s). You can repeat this argument. If not provided, all projects will be processed.")
arg_parser.add_argument("--project_name_contains", action="append", help='Search for project names containing this value (case-insensitive). You can repeat this argument.')
arg_parser.add_argument("--project_tag_any", action="append", help='Tag(s) to match any in format key=value (e.g., app=AAA). You can repeat this.')
arg_parser.add_argument("--scan_type", action="append", help='Filter by scan engine type(s). You can repeat this argument. ' 
                                                             'Available types: sast, sca, containers, kics, apisec, sscs-secret-detection, sscs-scorecard. '
                                                             'If not provided, all scan types will be included.')
arg_parser.add_argument("--branch_name", action="append", help="Exact branch name(s). Can be repeated. If not provided, all branches are included.")
arg_parser.add_argument("--branch_name_contains", action="append", help="Partial branch name match (case-insensitive). Can be repeated.")
args = arg_parser.parse_args()

# Validate scan types if provided
valid_scan_types = ["sast", "apisec","sca", "containers", "kics", "sscs-secret-detection", "sscs-scorecard"]
if args.scan_type:
    invalid_types = [st for st in args.scan_type if st not in valid_scan_types]
    if invalid_types:
        print(f"❌ Invalid scan type(s): {', '.join(invalid_types)}")
        print(f"   Valid types: {', '.join(valid_scan_types)}")
        sys.exit(1)
    print(f"🔧 Filtering for scan types: {', '.join(args.scan_type)}")
 
# Prepare cutoff date
cutOffDateStr = "2019-08-01"
cutOffDate = parser.parse(cutOffDateStr)
utc = pytz.UTC
 
# Vuln holder
class vulnData:
    def __init__(self, projectName, branchName, tags, type, queryName, severity, fileName, line, language, packageName, packageVersion, CVE_Id,  recommendedVersion, status, state, foundAt, resultHash="",description=""):
        self.projectName = projectName
        self.branchName = branchName
        self.tags = tags
        self.type = type
        self.queryName = queryName
        self.severity = severity
        self.fileName = fileName
        self.line = line
        self.language = language
        self.packageName = packageName
        self.packageVersion = packageVersion
        self.CVE_Id = CVE_Id
        self.recommendedVersion = recommendedVersion
        self.status = status
        self.state = state
        self.foundAt = foundAt
        self.resultHash = resultHash
        self.description = description
 
# Convert object to dict
def to_dict(obj):
    base_dict = {
        "projectName": obj.projectName,
        "branchName": obj.branchName,
        "projectTags": ", ".join(f"{k}={v}" for k, v in obj.tags.items()) if isinstance(obj.tags, dict) else str(obj.tags),
        "type": obj.type,
        "queryName": obj.queryName,
        "severity": obj.severity,
        "fileName": obj.fileName,
        "line": obj.line,
        "language": obj.language,
        "packageName": obj.packageName,
        "packageVersion": obj.packageVersion,
        "package": f"{obj.packageName}:{obj.packageVersion}" if obj.packageName and obj.packageVersion else obj.packageName or obj.packageVersion,
        "CVE_Id": obj.CVE_Id,
        "recommendedVersion": obj.recommendedVersion,
        "status": obj.status,
        "state": obj.state,
        "foundAt": obj.foundAt,
        "resultHash": getattr(obj, "resultHash", ""),
        "description": obj.description,
    }
    # Add "image" as alias for language if type is container
    if obj.type == "sast":
        base_dict["vulnerability"] = obj.queryName
    if obj.type == "apisec":
        base_dict["vulnerability"] = obj.queryName        
    if obj.type == "containers":
        base_dict["image"] = obj.language  # since imageName:imageTag is stored in language
    if obj.type == "sca":
        base_dict["package"] = obj.queryName
    if obj.type == "kics":
        base_dict["vulnerability"] = obj.queryName
 
    return base_dict

# Function to fetch all results with pagination
def fetch_all_results(scan_id, batch_size=10000):
    """
    Fetch all results from a scan using pagination.
    NOTE: The 'offset' parameter represents PAGE NUMBER, not record offset!
    
    Args:
        scan_id: The scan ID to fetch results for
        batch_size: Number of results per API call (max 10000)
    
    Returns:
        List of all results
    """
    all_results = []
    page_number = 0  # API uses page numbers, not record offsets
    
    print(f"  📊 Fetching results with pagination...")
    
    while True:
        try:
            # Fetch a batch of results
            # IMPORTANT: offset = page number (0-indexed), not record offset
            print(f"  🔄 Page {page_number + 1}: Requesting offset (page)={page_number}, limit={batch_size}")
            scanData = get_all_scanners_results_by_scan_id(
                scan_id=scan_id,
                offset=page_number,  # This is the page number, not record offset
                limit=batch_size
            )
            
            # Debug: Check what the API returns
            total_count = scanData.get("totalCount", 0)
            batch_results = scanData.get("results", [])
            
            print(f"  📦 API Response - Batch size: {len(batch_results)}, Total available: {total_count}")
            
            if not batch_results:
                # No more results to fetch
                print(f"  ⚠️ No results in this batch, stopping pagination")
                break
            
            all_results.extend(batch_results)
            fetched_count = len(all_results)
            print(f"  ⏳ Progress: {fetched_count}/{total_count} results ({(fetched_count/total_count*100):.1f}%)")
            
            # Check if we've fetched all available results
            if fetched_count >= total_count:
                print(f"  ✅ Successfully fetched all {total_count} results")
                break
            
            # If we got fewer results than the limit, we've reached the end
            if len(batch_results) < batch_size:
                print(f"  ✅ Received {len(batch_results)} results (less than batch size), pagination complete")
                break
            
            # Move to the next page (increment page number by 1, not by batch_size)
            page_number += 1
            
        except Exception as e:
            print(f"  ⚠️ Error fetching results at page {page_number}: {e}")
            import traceback
            traceback.print_exc()
            break
    
    print(f"  ✅ Total results fetched: {len(all_results)}")
    return all_results
 
# Header definitions
headers_by_type = {
    "sast": ["projectName", "branchName", "projectTags", "type", "vulnerability", "severity", "fileName", "line", "language", "status", "state", "foundAt", "resultHash","description"],
    "sca": ["projectName", "branchName", "projectTags", "type", "severity", "package", "recommendedVersion", "CVE_Id", "status", "state", "foundAt"],
    "containers": ["projectName", "branchName", "projectTags", "type", "severity", "fileName", "image", "package", "CVE_Id", "status", "state", "foundAt", "description"],
    "kics": ["projectName", "branchName", "projectTags", "type", "vulnerability", "severity", "fileName", "line", "status", "state", "foundAt"],
    "apisec": ["projectName", "branchName", "projectTags", "type", "queryName", "severity", "fileName", "line", "language", "status", "state", "foundAt"],
    "sscs-secret-detection": ["projectName", "branchName", "projectTags", "type", "queryName", "severity", "fileName", "line", "status", "state", "foundAt"],
    "sscs-scorecard": ["projectName", "branchName", "projectTags", "type", "queryName", "severity", "fileName", "line", "language", "status", "state", "foundAt"],
}
 
#Fetch all latest scan of branches 
def get_latest_scan_per_branch(project_id, args):
    branch_scans = {}

    branches = get_branches(project_id=project_id, limit=200)

    for branch in branches:

        # ✅ Apply CLI branch filters here
        if not branch_matches_filters(branch, args):
            print(f"   ⏭️ Skipping branch (filtered): {branch}")
            continue

        scan_map = get_last_scan_info(
            project_ids=[project_id],
            branch=branch
        )

        scan = scan_map.get(project_id)
        if scan:
            branch_scans[branch] = scan
        else:
            print(f"   ⚠️ No scan found for branch: {branch}")

    return branch_scans

def branch_matches_filters(branch_name, args):
    # Exact match filter
    if args.branch_name and branch_name not in args.branch_name:
        return False

    # Partial match filter (case-insensitive)
    if args.branch_name_contains:
        branch_lower = branch_name.lower()
        if not any(b.lower() in branch_lower for b in args.branch_name_contains):
            return False

    return True


# Fetch all projects
allProjects = get_a_list_of_projects(limit=0)
matched_projects = []
# Handle multiple tags in key=value format
tag_filters_any = []
if args.project_tag_any:
    for tag in args.project_tag_any:
        if "=" in tag:
            key, value = tag.split("=", 1)
            tag_filters_any.append((key.strip(), value.strip()))
 
# Filter matched projects
for project in allProjects.projects:
    # If no filters provided, match all projects
    if not args.project_name and not args.project_name_contains and not args.project_tag_any:
        matched_projects.append(project)
        continue
    
    # Check for exact name match
    match_by_name = args.project_name and project.name.strip() in [name.strip() for name in args.project_name]
    
    # Check for partial name match (contains)
    match_by_name_contains = False
    if args.project_name_contains:
        project_name_lower = project.name.strip().lower()
        match_by_name_contains = any(
            search_term.strip().lower() in project_name_lower 
            for search_term in args.project_name_contains
        )
    
    # Check for tag match
    match_by_tag = False
    #print(f"🔍 {project.name} tags: {project.tags}")
    if tag_filters_any and isinstance(project.tags, dict):
        match_by_tag = any(
            project.tags.get(k, "").strip() == v for k, v in tag_filters_any
        )
 
    if match_by_name or match_by_name_contains or match_by_tag:
        matched_projects.append(project)
 
if not matched_projects:
    print("❌ No matching projects found.")
    sys.exit(1)

# Show summary of matched projects
if args.project_name or args.project_name_contains or args.project_tag_any:
    print(f"🔍 Found {len(matched_projects)} matching project(s)")
else:
    print(f"🔍 Processing all {len(matched_projects)} project(s)")
    
for project in matched_projects:
    print(f"   - {project.name}")
 
# Process findings
allTargetResults = []
processing_errors = defaultdict(int)
skipped_results = []

for project in matched_projects:
    print(f"📦 Processing project: {project.name}")
    latest_scans = get_latest_scan_per_branch(project.id, args)

    for branchName, scanInfo in latest_scans.items():
        print(f"🌿 Branch: {branchName} | Scan ID: {scanInfo.id}")

 
        if scanInfo:
            branchName = getattr(scanInfo, "branch", "N/A")
 
        scan_date_value = getattr(scanInfo, "createdAt", None) or getattr(scanInfo, "created_at", None)
        #Skip the project with a warning instead of crashing
        if not scan_date_value:
            print(f"⚠️ No creation date found for scan {scanInfo.id} in project {project.name}, skipping.")
            continue

        scanDate = parser.parse(scan_date_value) 

        if scanDate > utc.localize(cutOffDate):
            # Use the new pagination function to fetch all results
            allResults = fetch_all_results(scanInfo.id, batch_size=10000)
            
            print(f"  🔄 Processing {len(allResults)} results...")
            
            # Track result types for debugging
            result_type_counts = defaultdict(int)
 
            for idx, r in enumerate(allResults):
                try:
                    # Skip if scan type filter is active and this type is not included
                    if args.scan_type and r.type not in args.scan_type:
                        continue
                    
                    d = r.data
                    # FoundAt handling - only check top-level keys
                    # --- Robust foundAt extractor (works for all object types) ---
                    foundAt = None
                    try:
                        # 1. Try common top-level attributes on the result object (r)
                        foundAt = (
                            getattr(r, "foundAt", None)
                            or getattr(r, "firstFoundAt", None)
                            or getattr(r, "createdAt", None)
                        )

                        # 2. If not found, check the nested data object (d = r.data)
                        if not foundAt and d and isinstance(d, dict):
                            foundAt = (
                                d.get("foundAt")
                                or d.get("firstFoundAt")
                                or d.get("created")
                                or d.get("createdAt")
                            )

                        # 3. Handle a potential issue in the Checkmarx SDK where properties might be found_at
                        if not foundAt:
                            foundAt = getattr(r, "found_at", None)

                    except Exception as e:
                        # Log the failure but allow the logic to proceed with foundAt=None
                        print(f"⚠️ Failed to extract foundAt for result #{idx}: {e}")
                    # --- END of SIMPLIFIED Robust foundAt extractor ---



                            
                    def safe_get(obj, key): return obj.get(key) if obj else ""
                    
                    # Count result types
                    result_type_counts[r.type] += 1
                    # print(f"Debug: Result #{idx} r.resultId: {getattr(r, 'resultId', 'N/A')}, r.type: {r.type}, r.severity: {getattr(r, 'severity', 'N/A')}, foundAt: {foundAt}")
                    if r.type == "sast":
                        # print(f"Debug: Processing SAST result #{idx}")
                        # print(f"Debug: SAST result #{idx} data: {json.dumps(d, indent=2)}")
                        nodes = d.get("nodes")
                        # print(f"Debug: SAST result #{idx} nodes: {nodes.id() if nodes else 'N/A'}")
                        if nodes and len(nodes) > 0:
                            # allTargetResults.append(vulnData(project.name, branchName, project.tags, r.type, d.get("queryName"), r.severity, nodes[0].get("fileName"), nodes[0].get("line"), d.get("languageName"),  "", "", "", "", r.status, r.state, r.foundAt))
                            allTargetResults.append(vulnData(project.name, branchName, project.tags, r.type, d.get("queryName"), r.severity, nodes[0].get("fileName"), nodes[0].get("line"), d.get("languageName"), "", "", "", "", r.status, r.state, foundAt, d.get("resultHash"), r.description))
#                                                                                                                                                                                                                                                                                                                                             
                        else:
                            processing_errors[r.type] += 1
                            skipped_results.append(f"SAST result #{idx}: Missing nodes data")
                    elif r.type == "sca":
                        # allTargetResults.append(vulnData(project.name, branchName, project.tags, r.type, d.get("packageIdentifier"), r.severity,  "", "", "", d.get("packageName"), d.get("packageVersion"), r.id, d.get("recommendations"), r.status, r.state, r.foundAt))
                        allTargetResults.append(vulnData(project.name, branchName, project.tags, r.type, d.get("packageIdentifier"), r.severity, "", "", "", d.get("packageName"), d.get("packageVersion"), r.id, d.get("recommendations"), r.status, r.state, foundAt))
#                                                                                                                                                                                                                                                                                                                                                                               ^^^^^^^
                    elif r.type == "containers":
                        image_name = d.get("imageName", "")
                        image_tag = d.get("imageTag", "")
                        combined_image = f"{image_name}:{image_tag}" if image_name and image_tag else image_name or image_tag
                        description = getattr(r, "description", "") or d.get("vulnerabilityDetails", {}).get("description", "")
 
                        # allTargetResults.append(vulnData(
                        #     project.name, branchName, project.tags, r.type,
                        #     d.get("packageVersion"), r.severity,
                        #     d.get("imageFilePath"), "", combined_image,
                        #     d.get("packageName"), d.get("packageVersion"),
                        #     r.id, "", r.status, r.state, r.foundAt, description
                        # ))
                        allTargetResults.append(vulnData(
                        project.name, branchName, project.tags, r.type,
                        d.get("packageVersion"), r.severity,
                        d.get("imageFilePath"), "", combined_image,
                        d.get("packageName"), d.get("packageVersion"),
                        r.id, "", r.status, r.state, foundAt, description
                    
                        ))
                    elif r.type in ["kics", "apisec", "sscs-secret-detection", "sscs-scorecard"]:
                        query_or_rule = d.get("queryName") or d.get("ruleName")
                        # allTargetResults.append(vulnData(project.name, branchName, project.tags, r.type, query_or_rule, r.severity, d.get("fileName"), d.get("line"), d.get("platform"), "", "", "", "", r.status, r.state, r.foundAt))
                        allTargetResults.append(vulnData(project.name, branchName, project.tags, r.type, query_or_rule, r.severity, d.get("fileName"), d.get("line"), d.get("platform"), "", "", "", "", r.status, r.state, foundAt))                                                                                              
                    else:
                        processing_errors["unknown_type"] += 1
                        skipped_results.append(f"Result #{idx}: Unknown type '{r.type}'")
                except Exception as e:
                    processing_errors[r.type] += 1
                    skipped_results.append(f"{r.type} result #{idx}: {str(e)}")
            
            print(f"  ✅ Successfully processed {len(allTargetResults)} results")
            
            # Show breakdown by result type
            if result_type_counts:
                print(f"  📊 Results by type:")
                for result_type, count in sorted(result_type_counts.items()):
                    print(f"     - {result_type}: {count} results")
            
            if processing_errors:
                print(f"  ⚠️ Skipped results due to errors:")
                for result_type, count in processing_errors.items():
                    print(f"     - {result_type}: {count} results")
        else:
            print(f"⏳ Skipping old scan for project: {project.name}")
    else:
        print(f"⚠️ No scan found for project: {project.name}")

# Print detailed error summary if there were any skipped results
if skipped_results:
    print(f"\n⚠️ Detailed error summary ({len(skipped_results)} results skipped):")
    for error in skipped_results[:10]:  # Show first 10 errors
        print(f"   {error}")
    if len(skipped_results) > 10:
        print(f"   ... and {len(skipped_results) - 10} more errors")
 
# Group and write to Excel
results_by_type = defaultdict(list)
for r in allTargetResults:
    results_by_type[r.type].append(r)

print(f"\n📊 Creating Excel sheets:")
for result_type, items in results_by_type.items():
    print(f"   - {result_type}: {len(items)} results")
 
wb = Workbook()
for idx, (result_type, items) in enumerate(results_by_type.items()):
    ws = wb.active if idx == 0 else wb.create_sheet(title=result_type)
    ws.title = result_type
    headers = headers_by_type.get(result_type, [])
    
    if not headers:
        print(f"   ⚠️ Warning: No headers defined for type '{result_type}', using default headers")
        # Use all available fields as headers if no specific headers are defined
        if items:
            sample_dict = to_dict(items[0])
            headers = list(sample_dict.keys())
    
    ws.append(headers)
 
    for item in items:
        data_dict = to_dict(item)
        row = [data_dict.get(h, "") for h in headers]
        ws.append(row)
 
    for col in ws.columns:
        max_len = max((len(str(cell.value)) if cell.value else 0) for cell in col)
        ws.column_dimensions[get_column_letter(col[0].column)].width = max_len + 2
    
    print(f"   ✅ Created sheet '{result_type}' with {len(items)} rows")
 
# Save Excel
currentDate = datetime.now().strftime("%d-%m-%Y")
fileName = f"Checkmarx_Findings_{currentDate}.xlsx"
wb.save(fileName)
print(f"✅ Excel file generated: {fileName}")
print(f"📈 Total findings exported: {len(allTargetResults)}")