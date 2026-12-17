
/* eslint-disable react-refresh/only-export-components */

export const avatarOptions = [
  { id: "developer", name: "Developer", color: "#DCCAD6", skin: "#D99A78", hair: "#302522", shirt: "#9B6048", hairStyle: 0 },
  { id: "tester", name: "Tester", color: "#D9C6AA", skin: "#F0C4A4", hair: "#E5DED0", shirt: "#438C83", hairStyle: 1, glasses: true },
  { id: "security", name: "Security", color: "#E75B4E", skin: "#985B42", hair: "#35231F", shirt: "#E9A02D", hairStyle: 2 },
  { id: "devops", name: "DevOps", color: "#55517C", skin: "#E9B28F", hair: "#35221E", shirt: "#4D9B85", hairStyle: 6 },
  { id: "researcher", name: "Researcher", color: "#568B61", skin: "#F0C7A5", hair: "#E7E1D5", shirt: "#687080", hairStyle: 3, glasses: true },
  { id: "architect", name: "Architect", color: "#D9A82D", skin: "#985A3F", hair: "#30251F", shirt: "#77738B", hairStyle: 5 },
  { id: "data", name: "Data", color: "#A9C8DD", skin: "#F1C5A7", hair: "#272B32", shirt: "#343E59", hairStyle: 8 },
  { id: "product", name: "Product", color: "#D9C6D8", skin: "#E6AD85", hair: "#75432F", shirt: "#385B83", hairStyle: 7 },
  { id: "designer", name: "Designer", color: "#43828A", skin: "#995B42", hair: "#29221D", shirt: "#E9A02D", hairStyle: 6 },
  { id: "cloud", name: "Cloud", color: "#936D6D", skin: "#EAC09D", hair: "#E0D8C8", shirt: "#BD3337", hairStyle: 4, glasses: true },
  { id: "ai", name: "AI Engineer", color: "#B85A94", skin: "#995B42", hair: "#302522", shirt: "#F2E5DC", hairStyle: 8 },
  { id: "fullstack", name: "Full Stack", color: "#DDBB39", skin: "#F0C3A2", hair: "#29221D", shirt: "#D64A42", hairStyle: 9 },
  { id: "creative", name: "Creative", color: "#C9B49E", skin: "#E9B28F", hair: "#C7BBA7", shirt: "#4B344B", hairStyle: 1, glasses: true },
  { id: "analyst", name: "Analyst", color: "#E99B35", skin: "#F0C3A2", hair: "#33251F", shirt: "#B94737", hairStyle: 5 },
  { id: "visionary", name: "Visionary", color: "#55517C", skin: "#E9B28F", hair: "#52B8D1", shirt: "#272B32", hairStyle: 10, glasses: true },
  { id: "sunshine", name: "Sunshine", color: "#558A62", skin: "#F3CBA9", hair: "#E7C98A", shirt: "#E98DAE", hairStyle: 3 },
  { id: "explorer", name: "Explorer", color: "#B65D91", skin: "#F1C3A1", hair: "#D8AE63", shirt: "#70A45B", hairStyle: 7 },
  { id: "artist", name: "Artist", color: "#4B7F88", skin: "#F0C4A5", hair: "#C85B35", shirt: "#E7A35A", hairStyle: 8 },
  { id: "scientist", name: "Scientist", color: "#82A994", skin: "#995B42", hair: "#292522", shirt: "#E4D8C9", hairStyle: 0, glasses: true },
  { id: "strategist", name: "Strategist", color: "#D8B73A", skin: "#F0C4A5", hair: "#35241E", shirt: "#E77B9E", hairStyle: 9 },
  { id: "mentor", name: "Mentor", color: "#E65A4E", skin: "#995B42", hair: "#302522", shirt: "#48566B", hairStyle: 2, glasses: true },
  { id: "creator", name: "Creator", color: "#78A995", skin: "#E8B18F", hair: "#9A4532", shirt: "#D96B88", hairStyle: 4 },
  { id: "coder", name: "Coder", color: "#A9C7DC", skin: "#E9B28F", hair: "#302522", shirt: "#D34C42", hairStyle: 11, glasses: true },
  { id: "innovator", name: "Innovator", color: "#E3C84A", skin: "#F0C4A5", hair: "#E15C38", shirt: "#66758C", hairStyle: 8 },
  { id: "pioneer", name: "Pioneer", color: "#B45A91", skin: "#E6AD85", hair: "#65412F", shirt: "#343A51", hairStyle: 5 }
];

export default function RoleAvatar({ role = "developer", size = 48 }) {
  const selected =
    avatarOptions.find((item) => item.id === role) || avatarOptions[0];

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
      <path
        d="M12 100 Q15 76 35 73 L65 73 Q85 76 88 100Z"
        fill={selected.shirt}
      />
      <path
        d="M40 68 L60 68 L63 82 Q50 89 37 82Z"
        fill={selected.skin}
      />
      <ellipse cx="50" cy="47" rx="25" ry="29" fill={selected.skin} />

      {/* Ears */}
      <ellipse cx="25" cy="49" rx="5" ry="8" fill={selected.skin} />
      <ellipse cx="75" cy="49" rx="5" ry="8" fill={selected.skin} />

      {/* Hair */}
      <path d={hair[selected.hairStyle]} fill={selected.hair} />
      <path
        d="M26 42 Q23 55 29 65"
        fill="none"
        stroke={selected.hair}
        strokeWidth="5"
        strokeLinecap="round"
      />
      <path
        d="M74 42 Q77 55 71 65"
        fill="none"
        stroke={selected.hair}
        strokeWidth="5"
        strokeLinecap="round"
      />

      {/* Facial features */}
      <path
        d="M35 42 Q41 39 45 42"
        fill="none"
        stroke="#49332F"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <path
        d="M55 42 Q61 39 65 42"
        fill="none"
        stroke="#49332F"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <ellipse cx="40" cy="49" rx="2.7" ry="3.4" fill="#302522" />
      <ellipse cx="60" cy="49" rx="2.7" ry="3.4" fill="#302522" />
      <circle cx="41" cy="48" r="0.9" fill="#FFFFFF" />
      <circle cx="61" cy="48" r="0.9" fill="#FFFFFF" />
      <path
        d="M50 49 Q47 55 50 57"
        fill="none"
        stroke="#A96F55"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <path
        d="M43 62 Q50 68 57 62"
        fill="none"
        stroke="#7D3F3A"
        strokeWidth="2.4"
        strokeLinecap="round"
      />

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
