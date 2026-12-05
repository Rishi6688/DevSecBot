
import os
import requests
import zipfile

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

def get_latest_successful_run():
    """Retrieve the latest successful workflow run."""

    response = requests.get(
        f"{BASE_URL}/actions/runs",
        headers=HEADERS,
        params={
            "branch": "master",
            "status": "success",
            "per_page": 10
        },
        timeout=30
    )

    response.raise_for_status()

    runs = response.json().get("workflow_runs", [])

    if not runs:
        raise ValueError("No successful workflow runs found.")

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
    destination_dir="github_artifacts"
):
    """Download and extract a JSON scan artifact."""

    run = get_latest_successful_run()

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