
const API_BASE_URL = "http://127.0.0.1:8001";

async function request(endpoint) {
  try {
    const response = await fetch(`${API_BASE_URL}${endpoint}`);

    if (!response.ok) {
      const error = await response.text();
      throw new Error(`API Error ${response.status}: ${error}`);
    }

    return await response.json();
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error(
        "Cannot connect to DevSecBot backend. Make sure FastAPI is running at http://127.0.0.1:8001."
      );
    }
    throw error;
  }
}

export const getFindings = () =>
  request("/api/findings");

export const getPullRequests = () =>
  request("/api/pull-requests");

export const getRepository = () =>
  request("/api/repository");
export const analyzeFinding = async (finding) => {
  const response = await fetch(`${API_BASE_URL}/analyze`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      check_id: finding.check_id,
      severity: finding.severity,
      path: finding.file || finding.path,
      start_line: finding.line || finding.start_line,
      message: finding.message,
      code: finding.code || finding.vulnerable_code || "",
    }),
  });

  if (!response.ok) {
    const error = await response.text();
    throw new Error(`Analysis Error ${response.status}: ${error}`);
  }

  return response.json();
};
export const getScanHistory = () => request("/api/scan-history");
async function postRequest(endpoint, payload) {
  try {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!response.ok) {
      throw new Error(`API Error ${response.status}: ${await response.text()}`);
    }

    return await response.json();
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error(
        "Cannot connect to DevSecBot backend. Make sure FastAPI is running at http://127.0.0.1:8001."
      );
    }
    throw error;
  }
}

export const applyFix = (payload) =>
  postRequest("/apply-fix", payload);

export const createGitHubRemediation = (payload) =>
  postRequest("/api/github/remediate", payload);


