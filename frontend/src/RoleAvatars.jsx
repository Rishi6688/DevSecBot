/* eslint-disable react-refresh/only-export-components */
export const avatarOptions = [
  { id: "developer", name: "Developer", color: "#F5D9CC", skin: "#D99A78", hair: "#49332F", shirt: "#AA5C56", hairStyle: 0 },
  { id: "tester", name: "Tester", color: "#DDEBDD", skin: "#E7B18E", hair: "#342B2B", shirt: "#5D8B78", hairStyle: 1 },
  { id: "security", name: "Security", color: "#E5DDF3", skin: "#B97959", hair: "#29232B", shirt: "#7770A8", hairStyle: 2 },
  { id: "devops", name: "DevOps", color: "#DCE8F2", skin: "#E7B18E", hair: "#49332F", shirt: "#5B87A7", hairStyle: 3 },
  { id: "researcher", name: "Researcher", color: "#F4DFE1", skin: "#C98D70", hair: "#5A3732", shirt: "#B87582", hairStyle: 4, glasses: true },
  { id: "architect", name: "Architect", color: "#F5E8CF", skin: "#D99A78", hair: "#30282A", shirt: "#B28A52", hairStyle: 5 },
  { id: "data", name: "Data", color: "#E9E0F4", skin: "#A96F55", hair: "#352A29", shirt: "#806CA5", hairStyle: 6 },
  { id: "product", name: "Product", color: "#F5E4D7", skin: "#E8B28F", hair: "#49332F", shirt: "#B77D58", hairStyle: 7, glasses: true },
  { id: "designer", name: "Designer", color: "#F5DDE9", skin: "#E8B18F", hair: "#9A5146", shirt: "#C77E9A", hairStyle: 8 },
  { id: "cloud", name: "Cloud", color: "#DCEAF5", skin: "#A96F55", hair: "#30282A", shirt: "#5886A3", hairStyle: 9 },
  { id: "ai", name: "AI Engineer", color: "#E5E0F2", skin: "#D99A78", hair: "#49332F", shirt: "#8174A8", hairStyle: 10, glasses: true },
  { id: "fullstack", name: "Full Stack", color: "#F4E5D1", skin: "#C98D70", hair: "#30282A", shirt: "#B28A52", hairStyle: 11 }
];

export default function RoleAvatar({ role = "developer", size = 48 }) {
  const selected = avatarOptions.find((item) => item.id === role) || avatarOptions[0];

  const hair = [
    "M25 45 Q20 13 50 13 Q81 12 76 47 Q68 29 53 29 Q38 28 25 45Z",
    "M24 44 Q20 12 50 13 Q80 12 76 44 L70 36 Q50 26 30 39Z",
    "M23 47 Q18 10 50 11 Q82 10 77 47 Q72 30 62 28 L60 19 Q43 31 27 35Z",
    "M25 43 Q24 14 50 14 Q76 14 75 43 Q64 32 50 32 Q36 32 25 43Z",
    "M24 47 Q17 12 50 12 Q83 12 76 47 L72 60 Q67 34 50 31 Q33 34 28 60Z",
    "M24 45 Q20 11 50 12 Q80 11 76 45 Q68 28 50 27 Q32 28 24 45Z",
    "M24 45 Q20 13 50 13 Q80 13 76 45 L72 66 Q64 39 50 33 Q36 39 28 66Z",
    "M24 44 Q20 12 50 12 Q80 12 76 44 Q66 29 50 29 Q34 29 24 44Z",
    "M23 48 Q18 13 50 12 Q82 13 77 48 Q70 30 55 29 Q35 27 23 48Z",
    "M25 45 Q20 12 50 12 Q80 12 75 45 Q66 32 50 31 Q34 32 25 45Z",
    "M24 45 Q20 11 50 12 Q80 11 76 45 Q68 30 53 29 Q36 29 24 45Z",
    "M24 45 Q20 12 50 12 Q80 12 76 45 Q65 29 50 29 Q35 29 24 45Z"
  ];

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 100 100"
      role="img"
      aria-label={selected.name}
      style={{ display: "block", flexShrink: 0 }}
    >
      <circle cx="50" cy="50" r="49" fill={selected.color} />
      <path d="M12 100 Q15 76 35 73 L65 73 Q85 76 88 100Z" fill={selected.shirt} />
      <path d="M40 68 L60 68 L63 82 Q50 89 37 82Z" fill={selected.skin} />
      <ellipse cx="50" cy="47" rx="25" ry="29" fill={selected.skin} />

      {/* Ears */}
      <ellipse cx="25" cy="49" rx="5" ry="8" fill={selected.skin} />
      <ellipse cx="75" cy="49" rx="5" ry="8" fill={selected.skin} />

      {/* Hair stays above and around the face, never covering the features. */}
      <path d={hair[selected.hairStyle]} fill={selected.hair} />
      <path d="M26 42 Q23 55 29 65" fill="none" stroke={selected.hair} strokeWidth="5" strokeLinecap="round" />
      <path d="M74 42 Q77 55 71 65" fill="none" stroke={selected.hair} strokeWidth="5" strokeLinecap="round" />

      {/* Eyebrows, eyes, nose and smile are visible on every character. */}
      <path d="M35 42 Q41 39 45 42" fill="none" stroke="#49332F" strokeWidth="2.4" strokeLinecap="round" />
      <path d="M55 42 Q61 39 65 42" fill="none" stroke="#49332F" strokeWidth="2.4" strokeLinecap="round" />
      <ellipse cx="40" cy="49" rx="2.7" ry="3.4" fill="#302522" />
      <ellipse cx="60" cy="49" rx="2.7" ry="3.4" fill="#302522" />
      <circle cx="41" cy="48" r="0.9" fill="#FFFFFF" />
      <circle cx="61" cy="48" r="0.9" fill="#FFFFFF" />
      <path d="M50 49 Q47 55 50 57" fill="none" stroke="#A96F55" strokeWidth="1.8" strokeLinecap="round" />
      <path d="M43 62 Q50 68 57 62" fill="none" stroke="#7D3F3A" strokeWidth="2.4" strokeLinecap="round" />

      {selected.glasses && (
        <g fill="none" stroke="#49332F" strokeWidth="2.2">
          <rect x="32" y="44" width="16" height="13" rx="5" />
          <rect x="52" y="44" width="16" height="13" rx="5" />
          <path d="M48 49 H52" />
        </g>
      )}
    </svg>
  );
}