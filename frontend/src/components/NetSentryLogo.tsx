import React from "react";

interface NetSentryLogoProps {
  size?: number;
  className?: string;
}

export const NetSentryLogo: React.FC<NetSentryLogoProps> = ({
  size = 26,
  className = "",
}) => {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="NetSentry Quantum Core Logo"
    >
      <defs>
        <radialGradient id="nsCoreGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#E0F7FF" />
          <stop offset="45%" stopColor="#38BDF8" />
          <stop offset="100%" stopColor="#0284C7" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="nsOrbitA" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#38BDF8" />
          <stop offset="50%" stopColor="#0EA5E9" />
          <stop offset="100%" stopColor="#6366F1" />
        </linearGradient>
        <linearGradient id="nsOrbitB" x1="100%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="#7DD3FC" />
          <stop offset="100%" stopColor="#2563EB" />
        </linearGradient>
      </defs>

      {/* Soft core halo */}
      <circle cx="32" cy="32" r="14" fill="url(#nsCoreGlow)" opacity="0.55" />

      {/* 3 Quantum Orbits matching reference */}
      <ellipse
        cx="32"
        cy="32"
        rx="11.5"
        ry="26"
        stroke="url(#nsOrbitA)"
        strokeWidth="2.4"
      />
      <ellipse
        cx="32"
        cy="32"
        rx="11.5"
        ry="26"
        transform="rotate(60 32 32)"
        stroke="url(#nsOrbitB)"
        strokeWidth="2.4"
      />
      <ellipse
        cx="32"
        cy="32"
        rx="11.5"
        ry="26"
        transform="rotate(120 32 32)"
        stroke="url(#nsOrbitA)"
        strokeWidth="2.4"
      />

      {/* Orbital electron nodes */}
      <circle cx="32" cy="6.5" r="2.6" fill="#E0F7FF" />
      <circle cx="54" cy="44.5" r="2.4" fill="#7DD3FC" />
      <circle cx="10" cy="44.5" r="2.4" fill="#7DD3FC" />

      {/* Central bright nucleus */}
      <circle cx="32" cy="32" r="5.2" fill="#0EA5E9" />
      <circle cx="32" cy="32" r="2.7" fill="#F0F9FF" />
    </svg>
  );
};
