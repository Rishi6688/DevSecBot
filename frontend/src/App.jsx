
import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import RoleAvatar, { avatarOptions } from "./RoleAvatars";
import {
  getFindings,
  getPullRequests,
  getRepository,
  analyzeFinding,
  getScanHistory,
  applyFix,
  createGitHubRemediation
} from "./api";

import "./App.css";




const navGroups = [
  { label: "WORKSPACE", items: [{ id: "dashboard", icon: "grid", label: "Dashboard" }, { id: "vulnerabilities", icon: "bug", label: "Vulnerabilities", count: "08" }] },
  { label: "AUTOMATION", items: [{ id: "remediation", icon: "sparkles", label: "AI Remediation" }, { id: "pullrequests", icon: "git", label: "Pull Requests" }, { id: "history", icon: "clock", label: "Scan History" }] },
];

function Icon({ name, size = 18 }) {
  const paths = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>,
    bug: <><path d="M12 8V5m-4 3L6 6m10 2 2-2M5 13H3m18 0h-2M5 18H3m18 0h-2"/><rect x="7" y="8" width="10" height="13" rx="5"/><path d="M9 13h6m-6 4h6"/></>,
    sparkles: <><path d="m12 3 1.9 5.8L20 11l-6.1 2.2L12 19l-2-5.8L4 11l6-2.2L12 3Z"/><path d="m19 14 1.2 2.8L23 18l-2.8 1.2L19 22l-1.2-2.8L15 18l2.8-1.2L19 14Z"/></>,
    git: <><circle cx="6" cy="5" r="2"/><circle cx="18" cy="19" r="2"/><circle cx="6" cy="19" r="2"/><path d="M6 7v10m12 0v-3a4 4 0 0 0-4-4H6"/></>,
    clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
    shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></>,
    search: <><circle cx="11" cy="11" r="7"/><path d="m16 16 4 4"/></>,
    bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9m-8 12h4"/></>,
    arrow: <><path d="M7 17 17 7M7 7h10v10"/></>,
    chevron: <path d="m9 18 6-6-6-6"/>,
    alert: <><path d="m12 3 10 18H2L12 3Z"/><path d="M12 9v4m0 3h.01"/></>,
    check: <path d="m5 12 4 4L19 6"/>,
    code: <><path d="m8 8-4 4 4 4m8-8 4 4-4 4m-2-10-4 12"/></>,
    menu: <><path d="M4 6h16M4 12h16M4 18h16"/></>,
    activity: <path d="M3 12h4l3-8 4 16 3-8h4"/>,
    file: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6M8 13h8m-8 4h8"/></>,
  };
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[name] || paths.file}</svg>;
}

function Badge({ children, type = "neutral" }) {
  return <span className={`badge badge-${type}`}>{children}</span>;
}

/* DEVSECBOT EDITORIAL BOTANICAL WELCOME */
function Welcome({ onEnter }) {
  return (
    <main className="welcome-screen botanical-welcome">
      <div className="botanical-backdrop" aria-hidden="true">
        <div className="botanical-paper botanical-paper-pink" />
        <div className="botanical-paper botanical-paper-sage" />
        <div className="botanical-paper botanical-paper-rose" />
        <div className="botanical-flower flower-one"><i /><i /><i /><i /><i /></div>
        <div className="botanical-flower flower-two"><i /><i /><i /><i /><i /></div>
        <div className="botanical-stem stem-one" />
        <div className="botanical-stem stem-two" />
      </div>

      <header className="botanical-welcome-header">
        <div className="welcome-brand">
          <span className="welcome-brand-mark"><Icon name="shield" size={23} /></span>
          <span><strong>DevSecBot</strong><small>SECURITY INTELLIGENCE</small></span>
        </div>
        <span className="botanical-header-note">THOUGHTFUL SECURITY FOR MODERN TEAMS</span>
      </header>

      <section className="botanical-welcome-content">
        <div className="botanical-copy">
          <p className="welcome-kicker">BUILD WITH CONFIDENCE</p>
          <h1>Make room<br />for <em>better</em> code.</h1>
          <p className="welcome-description">
            Security should protect your momentum, not interrupt it.
            Discover vulnerabilities, explore AI-assisted fixes and
            keep your development workflow moving.
          </p>
          <button className="welcome-cta" onClick={onEnter}>
            Enter your workspace <Icon name="arrow" size={17} />
          </button>
          <p className="welcome-foot">Detect thoughtfully. Remediate confidently.</p>
        </div>

        <div className="botanical-editorial-art" aria-hidden="true">
          <div className="editorial-orbit" />
          <div className="editorial-seal">
            <span className="editorial-seal-icon"><Icon name="shield" size={54} /></span>
            <span className="editorial-seal-check"><Icon name="check" size={17} /></span>
          </div>
          <div className="editorial-caption">
            <span className="editorial-caption-rule" />
            <span>SECURITY, IN BLOOM</span>
            <small>Clear insight. Confident action.</small>
          </div>
          <div className="editorial-leaf leaf-a" />
          <div className="editorial-leaf leaf-b" />
        </div>
      </section>

      <footer className="botanical-welcome-footer">
        <span>DEVSECBOT</span>
        <span>AN AUTONOMOUS SECURITY REMEDIATION WORKSPACE</span>
      </footer>
    </main>
  );
}
function App() {
    const [page, setPage] = useState("welcome");
  const [profileName, setProfileName] = useState(() => localStorage.getItem("devsecbot-profile-name") || "");
  const [profileAvatar, setProfileAvatar] = useState(() => localStorage.getItem("devsecbot-profile-avatar") || "developer");
  const [profileOpen, setProfileOpen] = useState(false);
  const [draftProfileName, setDraftProfileName] = useState(profileName);
  const [draftProfileAvatar, setDraftProfileAvatar] = useState(profileAvatar);

  const openProfileEditor = () => {
    setDraftProfileName(profileName);
    setDraftProfileAvatar(profileAvatar);
    setProfileOpen(true);
  };

  const saveProfile = () => {
    setProfileName(draftProfileName.trim() || "User");
    setProfileAvatar(draftProfileAvatar);
    setProfileOpen(false);
  };

useEffect(() => {
    localStorage.setItem("devsecbot-profile-name", profileName);
    localStorage.setItem("devsecbot-profile-avatar", profileAvatar);
  }, [profileName, profileAvatar]);
  const [filter, setFilter] = useState("All");
  const [search, setSearch] = useState("");

  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [pullRequests, setPullRequests] = useState([]);
  const [repository, setRepository] = useState(null);
const [scanHistory, setScanHistory] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [apiError, setApiError] = useState("");

  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    let active = true;

    async function loadDashboardData() {
      setLoading(true);
      setApiError("");

      // Load findings first so other API failures cannot hide vulnerabilities.
      try {
        const findingsData = await getFindings();

        if (active) {
          setVulnerabilities(
            (findingsData.findings || []).map((finding) => ({
              ...finding,
              severity: finding.severity === "Error" ? "High" : finding.severity
            }))
          );
        }
      } catch (error) {
        if (active) {
          setApiError(error.message);
        }
      }

      // Load the remaining dashboard sections independently.
      const results = await Promise.allSettled([
        getPullRequests(),
        getRepository(),
        getScanHistory(),
      ]);

      if (!active) return;

      if (results[0].status === "fulfilled") {
        setPullRequests(results[0].value.pull_requests || []);
      }

      if (results[1].status === "fulfilled") {
        setRepository(results[1].value);
      }

      if (results[2].status === "fulfilled") {
        setScanHistory(results[2].value.runs || []);
      }

      setLoading(false);
    }

    loadDashboardData();

    return () => {
      active = false;
    };
  }, []);

  const filtered = useMemo(() => vulnerabilities.filter((item) => {
    const matchesFilter =
      filter === "All" || item.severity === filter;

    const matchesSearch =
      `${item.name} ${item.file} ${item.id}`
        .toLowerCase()
        .includes(search.toLowerCase());

    return matchesFilter && matchesSearch;
  }), [vulnerabilities, filter, search]);

  const title = {
    dashboard: "Dashboard",
    vulnerabilities: "Vulnerabilities",
    remediation: "AI Remediation",
    pullrequests: "Pull Requests",
    history: "Scan History",
  }[page];

  function navigate(id) {
    setPage(id);
    setMobileOpen(false);
  }

  if (page === "welcome") return <Welcome onEnter={() => navigate("dashboard")} />;

return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-mark"><Icon name="shield" size={23}/></div>
          <div><strong>DevSecBot</strong><span>SECURITY INTELLIGENCE</span></div>
        </div>

        <div className="workspace-label">YOUR WORKSPACE</div>
        {navGroups.map((group) => (
          <div className="nav-group" key={group.label}>
            <p className="nav-heading">{group.label}</p>
            {group.items.map((item) => (
              <button key={item.id} className={`nav-link ${page === item.id ? "active" : ""}`} onClick={() => navigate(item.id)}>
                <Icon name={item.icon}/><span>{item.label}</span>
                {item.count && <span className="nav-count">{item.count}</span>}
              </button>
            ))}
          </div>
        ))}

        <div className="sidebar-bottom">
          <div className="system-card">
            <span className="system-dot"/>
            <div><strong>System operational</strong><small>All services running</small></div>
          </div>
          <div className="profile">
  <div className="avatar"><RoleAvatar role={profileAvatar} size={46} /></div>
  <div><strong>{profileName || "Set your name"}</strong><small>Personal profile</small></div>
</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <button className="mobile-menu" onClick={() => setMobileOpen(!mobileOpen)} aria-label="Toggle navigation"><Icon name="menu"/></button>
          <div className="breadcrumbs">Workspace <Icon name="chevron" size={13}/> <strong>{title}</strong></div>
          <div className="top-actions">
            <button className="icon-button" aria-label="Search"><Icon name="search"/></button>
            <button className="icon-button" aria-label="Notifications"><Icon name="bell"/></button>
            <button
              type="button"
              className="top-avatar profile-top-trigger"
              aria-label="Edit profile"
              title="Edit profile"
              onClick={openProfileEditor}
            >
              <RoleAvatar role={profileAvatar} size={40} />
            </button>
            {profileOpen && createPortal(
              <div
                className="devsecbot-profile-overlay"
                onClick={() => setProfileOpen(false)}
              >
                <section
                  className="devsecbot-profile-dialog"
                  role="dialog"
                  aria-modal="true"
                  aria-label="Edit profile"
                  onClick={(event) => event.stopPropagation()}
                >
                  <div className="profile-dialog-heading">
                    <div>
                      <strong>Edit Profile</strong>
                      <span>Make this workspace yours</span>
                    </div>

                    <button
                      type="button"
                      className="profile-close-button"
                      onClick={() => setProfileOpen(false)}
                      aria-label="Close profile editor"
                    >
                      ×
                    </button>
                  </div>

                  <label className="profile-name-label" htmlFor="profile-name">
                    Display name
                  </label>

                  <input
                    id="profile-name"
                    className="profile-name-input"
                    value={draftProfileName}
                    onChange={(event) => setDraftProfileName(event.target.value)}
                    placeholder="Enter your name"
                    maxLength={30}
                  />

                  <p className="profile-avatar-heading">
                    Choose your character
                  </p>

                  <div className="role-avatar-grid">
                    {avatarOptions.map((avatar) => (
                      <button
                        key={avatar.id}
                        type="button"
                        onClick={() => setDraftProfileAvatar(avatar.id)}
                        className={`role-avatar-choice ${
                          draftProfileAvatar === avatar.id ? "selected" : ""
                        }`}
                        aria-pressed={draftProfileAvatar === avatar.id}
                      >
                        <span className="role-avatar-image">
                          <RoleAvatar role={avatar.id} size={64} />

                          {draftProfileAvatar === avatar.id && (
                            <span className="avatar-selected-check">✓</span>
                          )}
                        </span>

                        <span className="role-avatar-name">
                          {avatar.name}
                        </span>
                      </button>
                    ))}
                  </div>

                  <div className="profile-dialog-actions">
                    <button
                      type="button"
                      className="profile-cancel-button"
                      onClick={() => setProfileOpen(false)}
                    >
                      Cancel
                    </button>

                    <button
                      type="button"
                      className="profile-save-button"
                      onClick={saveProfile}
                    >
                      Save Profile
                    </button>
                  </div>
                </section>
              </div>,
              document.body
            )}
          </div>
        </header>

        <div className="page-content">
          <div className="page-heading">
            <div>
              <p className="eyebrow">SECURITY INTELLIGENCE WORKSPACE</p>
              <h1>{title}</h1>
              <p className="page-subtitle">{page === "dashboard" ? "Your application's security posture, at a glance." : page === "vulnerabilities" ? "Identify, investigate and prioritise security risks." : page === "remediation" ? "Understand vulnerabilities and review AI-assisted fixes." : page === "pullrequests" ? "Track remediation changes through your GitHub workflow." : "Review previous security scans and their outcomes."}</p>
            </div>
            <div className="heading-status"><span className="system-dot"/> Workspace active</div>
          </div>
          {loading && (
  <p className="integration-note">Loading live repository data...</p>
)}

{apiError && (
  <p className="integration-note">
    Could not load dashboard data: {apiError}
  </p>
)}

          {page === "dashboard" && (
  <Dashboard
    navigate={navigate}
    vulnerabilities={vulnerabilities}
    pullRequests={pullRequests}
    repository={repository}
  />
)}
          {page === "vulnerabilities" && <Vulnerabilities filtered={filtered} filter={filter} setFilter={setFilter} search={search} setSearch={setSearch} setSelected={setSelected} navigate={navigate} totalCount={vulnerabilities.length}/>}
          {page === "remediation" && <Remediation selected={selected}/>}
          {page === "pullrequests" && (
  <PullRequests pullRequests={pullRequests} />
)}
          {page === "history" && <History scanHistory={scanHistory} />}
        </div>
        <footer className="footer"><span>DevSecBot Ã‚Â© 2026</span><span>Autonomous security remediation <span className="footer-dot">Ã¢â‚¬Â¢</span> Built for secure development</span></footer>
      </main>
    </div>
  );
}

  function Dashboard({ navigate, vulnerabilities, pullRequests }) {
  const total = vulnerabilities.length;

  const high = vulnerabilities.filter(
    (item) => item.severity === "High" || item.severity === "Critical"
  ).length;
  const criticalCount = vulnerabilities.filter(
  (item) => item.severity === "Critical"
).length;

const highCount = vulnerabilities.filter(
  (item) => item.severity === "High"
).length;

const mediumCount = vulnerabilities.filter(
  (item) => item.severity === "Medium"
).length;

const lowCount = vulnerabilities.filter(
  (item) => item.severity === "Low"
).length;

  const metrics = [
    {
      label: "Total vulnerabilities",
      value: total,
      note: "Across scanned files",
      icon: "bug",
      color: "blue"
    },
    {
      label: "High severity",
      value: high,
      note: "Requires attention",
      icon: "alert",
      color: "red"
    },
    {
      label: "AI remediations",
      value: "0",
      note: "No remediations yet",
      icon: "sparkles",
      color: "green"
    },
    {
      label: "Pull requests",
      value: pullRequests.length,
      note: "GitHub repository",
      icon: "git",
      color: "purple"
    }
  ];
  return <>
    <section className="hero-panel">
      <div className="hero-copy">
        <Badge type="hero">AUTONOMOUS SECURITY REMEDIATION</Badge>
        <h2>Stay ahead of vulnerabilities.</h2>
        <p>Detect, analyse and remediate security issues with AI-assisted workflows built for modern development teams.</p>
        <button className="primary-button" onClick={() => navigate("vulnerabilities")}>Explore vulnerabilities <Icon name="arrow" size={16}/></button>
      </div>
      <div className="hero-visual"><div className="hero-orbit orbit-one"/><div className="hero-orbit orbit-two"/><div className="hero-shield"><Icon name="shield" size={76}/><span><Icon name="check" size={24}/></span></div><div className="floating-tag"><span className="system-dot"/> Security monitoring active</div></div>
    </section>

    <div className="section-title"><div><h2>Security overview</h2><p>A snapshot of your application's security posture.</p></div><span className="muted-label">PROJECT OVERVIEW</span></div>
    <section className="metrics-grid">
      {metrics.map((metric) => <article className="metric-card" key={metric.label}>
        <div className={`metric-icon ${metric.color}`}><Icon name={metric.icon}/></div>
        <div className="metric-value">{metric.value}</div>
        <div className="metric-label">{metric.label}</div>
        <div className="metric-note">{metric.note}</div>
      </article>)}
    </section>

    <section className="dashboard-grid">
      <article className="panel activity-panel">
        <div className="panel-header"><div><h3>Recent security activity</h3><p>Latest events across your workspace</p></div><button className="text-button" onClick={() => navigate("history")}>View history <Icon name="arrow" size={14}/></button></div>
        <div className="activity-list">
  <div className="empty-activity">
    <p>No recent activity available.</p>
    <span>
      Activity tracking will appear here when scan history is connected.
    </span>
  </div>
</div>
      </article>
      <article className="panel severity-panel">
        <div className="panel-header"><div><h3>Severity distribution</h3><p>Findings by risk level</p></div></div>
        <div className="severity-total">
  <strong>{total}</strong>
  <span>Total findings</span>
</div>

<div className="severity-bars">
  <SeverityBar label="Critical" count={criticalCount} total={total} color="critical" />
  <SeverityBar label="High" count={highCount} total={total} color="high" />
  <SeverityBar label="Medium" count={mediumCount} total={total} color="medium" />
  <SeverityBar label="Low" count={lowCount} total={total} color="low" />
</div>
      </article>
    </section>
    <section className="panel quick-panel"><div><h3>Continue securing your code</h3><p>Review detected issues and inspect AI-generated remediation suggestions.</p></div><button className="secondary-button" onClick={() => navigate("vulnerabilities")}>Review findings <Icon name="chevron" size={15}/></button></section>
  </>;
}


function SeverityBar({ label, count, total, color }) {
  return <div className="severity-row"><div><span>{label}</span><strong>{count}</strong></div><div className="bar-track"><div className={`bar-fill ${color}`} style={{ width: `${count / total * 100}%` }}/></div></div>;
}


function Vulnerabilities({
  filtered,
  filter,
  setFilter,
  search,
  setSearch,
  setSelected,
  navigate,
  totalCount
}) {
  return (
    <section className="panel table-panel">
      <div className="panel-header">
        <div>
          <h3>Detected vulnerabilities</h3>
          <p>Review and prioritise security findings in your repository.</p>
        </div>
        <Badge type="info">{filtered.length} findings</Badge>
      </div>

      <div className="table-toolbar">
        <div className="search-field">
          <Icon name="search" size={17} />
          <input
            placeholder="Search vulnerabilities or files..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <div className="filter-group">
          {["All", "Critical", "High", "Medium", "Low"].map((item) => (
            <button
              key={item}
              className={filter === item ? "filter-active" : ""}
              onClick={() => setFilter(item)}
            >
              {item}
            </button>
          ))}
        </div>
      </div>

      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>VULNERABILITY</th>
              <th>FILE LOCATION</th>
              <th>SEVERITY</th>
              <th>STATUS</th>
              <th></th>
            </tr>
          </thead>

          <tbody>
            {filtered.map((item) => (
              <tr key={item.id}>
                <td>
                  <strong>{item.name}</strong>
                  <small>{item.id}</small>
                </td>

                <td>
                  <span className="file-cell">
                    <Icon name="file" size={15} />
                    {item.file} : {item.line}
                  </span>
                </td>

                <td>
                  <Badge
                    type={
                      item.severity === "Critical" || item.severity === "High"
                        ? "danger"
                        : item.severity === "Medium"
                        ? "warning"
                        : "success"
                    }
                  >
                    {item.severity}
                  </Badge>
                </td>

                <td>
                  <span className="status-text">{item.status}</span>
                </td>

                <td>
                  <button
                    className="row-action"
                    onClick={() => {
                      setSelected(item);
                      navigate("remediation");
                    }}
                  >
                    View <Icon name="arrow" size={13} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {filtered.length === 0 && (
        <div className="empty-state">
          {totalCount === 0
            ? "No Semgrep findings are currently reported."
            : "No vulnerabilities match your search or selected filter."}
        </div>
      )}
    </section>
  );
}



function Remediation({ selected }) {
  const [analysis, setAnalysis] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");
  const [actionLoading, setActionLoading] = useState("");
  const [actionMessage, setActionMessage] = useState("");
  const [actionError, setActionError] = useState("");

  // Reset previous remediation data when another vulnerability is selected.
  useEffect(() => {
    setAnalysis(null);
    setAnalysisError("");
    setActionLoading("");
    setActionMessage("");
    setActionError("");
  }, [selected?.id]);

  const handleAnalyze = async () => {
    setAnalyzing(true);
    setAnalysisError("");
    setAnalysis(null);

    try {
      const result = await analyzeFinding(selected);
      setAnalysis({
  ...(result.analysis || {}),
  original_code:
    result.analysis?.vulnerable_code ??
    result.analysis?.original_code ??
    result.original_code,
  fixed_code: result.analysis?.fixed_code ?? result.fixed_code,
  patch_status: result.analysis?.patch_status ?? result.patch_status
});

    } catch (error) {
      setAnalysisError(error.message);
    } finally {
      setAnalyzing(false);
    }
  };

  const handleApplyFix = async () => {
    const original = analysis?.vulnerable_code || analysis?.original_code || selected.code;
    const fixed = analysis?.fixed_code;

    if (!original || !fixed) {
      setActionError("Original or fixed code is unavailable. Run AI analysis first.");
      return;
    }

    setActionLoading("local");
    setActionError("");
    setActionMessage("");

    try {
      const result = await applyFix({
        path: selected.file,
        vulnerable_code: original,
        fixed_code: fixed,
      });
      setActionMessage(result.message || JSON.stringify(result));
    } catch (error) {
      setActionError(error.message);
    } finally {
      setActionLoading("");
    }
  };

  const handleGitHubRemediation = async () => {
    const original = analysis?.vulnerable_code || analysis?.original_code || selected.code;
    const fixed = analysis?.fixed_code;

    if (!original || !fixed) {
      setActionError("Original or fixed code is unavailable. Run AI analysis first.");
      return;
    }

    if (!window.confirm(
      "This will create a live GitHub branch, commit and pull request. Continue?"
    )) return;

    setActionLoading("github");
    setActionError("");
    setActionMessage("");

    try {
      const result = await createGitHubRemediation({
        file_path: selected.file,
        vulnerable_code: original,
        fixed_code: fixed,
        branch_name: `devsecbot/fix-${Date.now()}`,
        pr_title: `Security fix: ${selected.name || selected.id}`,
        pr_description: `Remediation proposal for ${selected.file}, line ${selected.line}. Review and validate before merging.`,
        commit_message: "DevSecBot: Apply security remediation",
        confirm_live: true,
      });
      setActionMessage(result.message || JSON.stringify(result));
    } catch (error) {
      setActionError(error.message);
    } finally {
      setActionLoading("");
    }
  };

  if (!selected) {
    return (
      <section className="panel empty-state">
        <Icon name="shield" size={28} />
        <h3>No vulnerability selected</h3>
        <p>
          Select a vulnerability from the Vulnerabilities page
          to view its AI remediation details.
        </p>
      </section>
    );
  }

  return (
    <div className="remediation-layout">
      <section className="panel remediation-main">

        <div className="panel-header">
          <div>
            <h3>AI remediation workspace</h3>
            <p>Review the analysis and proposed code changes.</p>
          </div>
          <Badge type="warning">Awaiting review</Badge>
        </div>

        <div className="finding-banner">
          <div className="finding-icon">
            <Icon name="bug" size={22} />
          </div>

          <div>
            <span className="eyebrow">SELECTED VULNERABILITY</span>
            <h2>{selected.name}</h2>
            <p>
              {selected.file} Ã‚Â· Line {selected.line} Ã‚Â· {selected.id}
            </p>
          </div>

          <Badge
            type={
              selected.severity === "Critical" ||
              selected.severity === "High"
                ? "danger"
                : "warning"
            }
          >
            {selected.severity}
          </Badge>
        </div>

        <div className="analysis-block">
          <div className="block-heading">
            <Icon name="sparkles" size={18} />
            AI Security Analysis
          </div>

          <p>
            {selected.message ||
              "No detailed description is available for this finding."}
          </p>

          {!analysis ? (
            <p>
              Click "Analyse with AI" to generate the vulnerability
              explanation and recommended fix.
            </p>
          ) : (
            <>
              <h4>Explanation</h4>
              <p>
                {analysis.explanation || "No explanation provided."}
              </p>

              <h4>Root Cause</h4>
              <p>
                {analysis.root_cause || "Root cause not provided."}
              </p>

              <h4>Tests Required</h4>
              <p>
                {Array.isArray(analysis.tests_required)
                  ? analysis.tests_required.join(", ")
                  : analysis.tests_required || "No tests specified."}
              </p>
            </>
          )}
        </div>

        <div className="code-section">
          <div className="code-heading">
            <span>
              <Icon name="code" size={16} />
              Vulnerability and proposed fix
            </span>

            <Badge
  type={
    analysis?.patch_status === "proposed"
      ? "success"
      : analysis?.patch_status === "manual_review_required"
      ? "warning"
      : "info"
  }
>
  {analysis?.patch_status === "proposed"
    ? "Fix proposed"
    : analysis?.patch_status === "manual_review_required"
    ? "Manual review required"
    : "Awaiting AI analysis"}
</Badge>
          </div>

          <div className="code-columns">
            <div>
              <span className="code-label before">DETECTED CODE</span>
              <pre>
                <code>
                  {analysis?.original_code ||
  selected.code ||
  "Source code unavailable."}
                </code>
              </pre>
            </div>

            <div>
              <span className="code-label after">PROPOSED FIX</span>
              <pre>
                <code>
                  {analysis?.fixed_code ||
  "Run AI analysis to view the proposed fix."}
                </code>
              </pre>
            </div>
          </div>

          {analysis?.fix_limitation && (
            <p className="integration-note">
              Limitation: {analysis.fix_limitation}
            </p>
          )}
        </div>

        {analysisError && (
          <p className="integration-note">
            AI analysis failed: {analysisError}
          </p>
        )}

        <div className="review-note">
          <Icon name="alert" size={17} />
          <span>
            Review AI-generated changes and run validation before
            creating or merging a pull request.
          </span>
        </div>

        <div className="action-row">
          <button className="primary-button" onClick={handleAnalyze} disabled={analyzing || !!actionLoading}>
            {analyzing ? "Analysing..." : "Analyse with AI"}
          </button>
          <button className="primary-button" onClick={handleApplyFix} disabled={!analysis?.fixed_code || !!actionLoading}>
            {actionLoading === "local" ? "Applying..." : "Apply Fix Locally"}
          </button>
          <button className="primary-button" onClick={handleGitHubRemediation} disabled={!analysis?.fixed_code || !!actionLoading}>
            {actionLoading === "github" ? "Creating PR..." : "Create GitHub PR"}
          </button>
        </div>
        {actionMessage && <p className="integration-note">{actionMessage}</p>}
        {actionError && <p className="integration-note">Action failed: {actionError}</p>}

      </section>

      <aside className="panel remediation-side">
        <h3>Remediation details</h3>

        <div className="detail-item">
          <span>Finding ID</span>
          <strong>{selected.id}</strong>
        </div>

        <div className="detail-item">
          <span>File</span>
          <strong>{selected.file}</strong>
        </div>

        <div className="detail-item">
          <span>Line number</span>
          <strong>{selected.line}</strong>
        </div>

        <div className="detail-item">
          <span>Severity</span>
          <Badge type="danger">{selected.severity}</Badge>
        </div>

        <div className="detail-item">
          <span>Remediation status</span>
          <Badge type="warning">{selected.status}</Badge>
        </div>

        <div className="side-callout">
          <Icon name="shield" size={20} />
          <strong>Human review matters</strong>
          <p>
            AI suggestions should be validated before they are
            committed to your repository.
          </p>
        </div>
      </aside>
    </div>
  );
}

  
function PullRequests({ pullRequests }) {
  return (
    <section className="panel table-panel">
      <div className="panel-header">
        <div>
          <h3>GitHub pull requests</h3>
          <p>Track code changes proposed by DevSecBot.</p>
        </div>
        <Badge type="info">Repository workflow</Badge>
      </div>

      {pullRequests.length === 0 ? (
        <div className="empty-activity">
          <p>No pull requests found.</p>
        </div>
      ) : (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>PULL REQUEST</th>
                <th>BRANCH</th>
                <th>CREATED</th>
                <th>STATUS</th>
              </tr>
            </thead>
            <tbody>
              {pullRequests.map((pr) => (
                <tr key={pr.number}>
                  <td>
                    <strong>{pr.title}</strong>
                    <small>#{pr.number}</small>
                  </td>
                  <td>
                    <span className="branch-cell">{pr.head || "—"}</span>
                  </td>
                  <td>
                    {pr.created_at
                      ? new Date(pr.created_at).toLocaleDateString()
                      : "—"}
                  </td>
                  <td>
                    <Badge type={pr.state === "open" ? "success" : "info"}>
                      {pr.state || "Unknown"}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
function History({ scanHistory = [] }) {
  return (
    <section className="panel table-panel">
      <div className="panel-header">
        <div>
          <h3>Scan history</h3>
          <p>Security assessment activity across your project.</p>
        </div>
        <Badge type="info">{scanHistory.length} scans recorded</Badge>
      </div>

      {scanHistory.length === 0 ? (
        <div className="empty-activity">
          <p>No scan history available yet.</p>
        </div>
      ) : (
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>SCAN ID</th>
                <th>WORKFLOW</th>
                <th>BRANCH</th>
                <th>STATUS</th>
                <th>RESULT</th>
                <th>SCANNED AT</th>
              </tr>
            </thead>
            <tbody>
              {scanHistory.map((scan) => (
                <tr key={scan.id}>
                  <td>#{scan.id}</td>
                  <td>{scan.name || "Security Scan"}</td>
                  <td>{scan.branch || "—"}</td>
                  <td>{scan.status || "—"}</td>
                  <td>
                    <Badge type={
                      scan.conclusion === "success"
                        ? "success"
                        : scan.conclusion === "failure"
                        ? "danger"
                        : "info"
                    }>
                      {scan.conclusion || "Pending"}
                    </Badge>
                  </td>
                  <td>
                    {scan.created_at
                      ? new Date(scan.created_at).toLocaleString()
                      : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
export default App;