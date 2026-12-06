
import os
import requests
import zipfile
import base64
import io

from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")

OWNER = "Rishi6688"
REPOSITORY = "DevSecBot"

BASE_URL = (
    f"https://api.github.com/repos/"
    f"{OWNER}/{REPOSITORY}"
)

HEADERS = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28"
}

def check_github_connection():
    """Check GitHub API authentication."""

    if not GITHUB_TOKEN:
        raise ValueError("GITHUB_TOKEN is missing.")

    response = requests.get(
        f"{BASE_URL}/actions/runs",
        headers=HEADERS,
        timeout=30
    )

    response.raise_for_status()

    return {
        "status": "connected",
        "workflow_runs": len(
            response.json().get("workflow_runs", [])
        )
    }

def get_latest_successful_run(branch="master"):
    """Retrieve the latest successful workflow run for a branch."""

    response = requests.get(
        f"{BASE_URL}/actions/runs",
        headers=HEADERS,
        params={
            "branch": branch,
            "status": "success",
            "per_page": 10
        },
        timeout=30
    )

    response.raise_for_status()

    runs = response.json().get("workflow_runs", [])

    if not runs:
        raise ValueError(
            f"No successful workflow runs found on branch '{branch}'."
        )

    return runs[0]

def get_run_artifacts(run_id):
    """List artifacts uploaded by a workflow run."""

    response = requests.get(
        f"{BASE_URL}/actions/runs/{run_id}/artifacts",
        headers=HEADERS,
        timeout=30
    )

    response.raise_for_status()

    return response.json().get("artifacts", [])

def download_scan_artifact(
    artifact_name,
    destination_dir="github_artifacts",
    branch="master"
):
    """Download and extract a JSON scan artifact."""

    run = get_latest_successful_run(branch=branch)

    artifacts = get_run_artifacts(run["id"])

    artifact = next(
        (
            item for item in artifacts
            if item["name"] == artifact_name
            and not item.get("expired", False)
        ),
        None
    )

    if artifact is None:
        raise ValueError(
            f"Artifact '{artifact_name}' not found "
            f"in workflow run {run['id']}."
        )

    download_url = (
        f"{BASE_URL}/actions/artifacts/"
        f"{artifact['id']}/zip"
    )

    response = requests.get(
        download_url,
        headers=HEADERS,
        timeout=60
    )

    response.raise_for_status()

    output_dir = Path(destination_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    zip_path = output_dir / f"{artifact_name}.zip"

    zip_path.write_bytes(response.content)

    extracted_files = []

    with zipfile.ZipFile(zip_path, "r") as archive:

        for item in archive.infolist():

            if (
                not item.is_dir()
                and Path(item.filename).suffix.lower() == ".json"
            ):
                filename = Path(item.filename).name

                if not filename:
                    continue

                output_path = output_dir / filename

                output_path.write_bytes(
                    archive.read(item)
                )

                extracted_files.append(str(output_path))

    if not extracted_files:
        raise ValueError("No JSON file found in the artifact.")

    return {
        "workflow_run_id": run["id"],
        "artifact_name": artifact_name,
        "files": extracted_files
    }


def upload_patched_project(
    project_dir="patched_project",
    branch="patched-rescan",
    source_branch="feature/patched-rescan-workflow"
):
    """Upload the patched project ZIP to a dedicated GitHub branch."""

    if not GITHUB_TOKEN:
        raise ValueError("GITHUB_TOKEN is missing.")

    project_path = Path(project_dir).resolve()

    if not project_path.is_dir():
        raise FileNotFoundError(
            f"Patched project not found: {project_path}"
        )

    # Create ZIP while preserving the patched_project directory.
    buffer = io.BytesIO()

    with zipfile.ZipFile(
        buffer, "w", zipfile.ZIP_DEFLATED
    ) as archive:
        for file_path in project_path.rglob("*"):
            if file_path.is_file():
                archive.write(
                    file_path,
                    file_path.relative_to(project_path.parent)
                )

    zip_content = buffer.getvalue()

    if len(zip_content) > 90 * 1024 * 1024:
        raise ValueError(
            "ZIP exceeds the safe GitHub Contents API upload limit."
        )

    # Find or create the destination branch.
    ref_url = f"{BASE_URL}/git/ref/heads/{source_branch}"
    response = requests.get(
        ref_url,
        headers=HEADERS,
        timeout=30
    )
    response.raise_for_status()

    source_sha = response.json()["object"]["sha"]

    destination_ref_url = f"{BASE_URL}/git/ref/heads/{branch}"
    branch_response = requests.get(
        destination_ref_url,
        headers=HEADERS,
        timeout=30
    )

    if branch_response.status_code == 404:
        create_response = requests.post(
            f"{BASE_URL}/git/refs",
            headers=HEADERS,
            json={
                "ref": f"refs/heads/{branch}",
                "sha": source_sha
            },
            timeout=30
        )
        create_response.raise_for_status()

    else:
        branch_response.raise_for_status()

    # Check whether the ZIP already exists on the branch.
    file_url = f"{BASE_URL}/contents/patched_project.zip"

    existing_response = requests.get(
        file_url,
        headers=HEADERS,
        params={"ref": branch},
        timeout=30
    )

    payload = {
        "message": "Upload patched project for security rescan",
        "content": base64.b64encode(zip_content).decode("ascii"),
        "branch": branch
    }

    if existing_response.status_code == 200:
        payload["sha"] = existing_response.json()["sha"]
    elif existing_response.status_code != 404:
        existing_response.raise_for_status()

    # Uploading the file creates a commit and triggers GitHub Actions.
    upload_response = requests.put(
        file_url,
        headers=HEADERS,
        json=payload,
        timeout=120
    )
    upload_response.raise_for_status()

    return {
        "status": "uploaded",
        "branch": branch,
        "file": "patched_project.zip",
        "commit_sha": upload_response.json()["commit"]["sha"]
    }
