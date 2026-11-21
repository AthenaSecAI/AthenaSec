/*
  Visual mode's small drawn icons, one stroke weight to match the nav
  and AttackGlyph sets. Decorative: the text beside each says the same.
*/
const PATHS = {
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-5-5',
  puzzle: 'M8 4h4v2a2 2 0 1 0 4 0V4h4v6h-2a2 2 0 1 0 0 4h2v6h-6v-2a2 2 0 1 0-4 0v2H4v-6h2a2 2 0 1 0 0-4H4V4z',
  globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
  laptop: 'M5 5h14v10H5zM2 19h20',
  eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  bell: 'M6 9a6 6 0 0 1 12 0c0 6 3 8 3 8H3s3-2 3-8M10 21h4',
  folder: 'M3 6h6l2 2h10v11H3z',
  bulb: 'M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10.5c.8.8 1 1.5 1 2.5h6c0-1 .2-1.7 1-2.5A6 6 0 0 0 12 3z',
  send: 'M3 11l18-8-8 18-2-8z',
  download: 'M12 3v12M7 10l5 5 5-5M4 19h16',
  barrier: 'M3 8h18v6H3zM6 14v6M18 14v6M7 8l4 6M13 8l4 6',
  plug: 'M9 3v5M15 3v5M7 8h10v4a5 5 0 0 1-10 0zM12 17v4',
  pause: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM10 9v6M14 9v6',
  stop: 'M8 3h8l5 5v8l-5 5H8l-5-5V8zM9 12h6',
  box: 'M3 7l9-4 9 4v10l-9 4-9-4zM3 7l9 4 9-4M12 11v10',
  key: 'M10 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM13 11l8 8M17 15l2-2M19 17l2-2',
  forbid: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM5.6 5.6l12.8 12.8',
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14',
  shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
  crown: 'M3 18l2-10 5 4 2-7 2 7 5-4 2 10z',
  temple: 'M3 9l9-5 9 5zM5 9v9M10 9v9M14 9v9M19 9v9M3 21h18',
  pencil: 'M4 20h4L19 9l-4-4L4 16zM14 6l4 4',
  check: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12l3 3 5-6',
  gauge: 'M4 17a8 8 0 1 1 16 0M12 17l4-5',
  hourglass: 'M7 3h10M7 21h10M8 3c0 5 8 5 8 9s-8 4-8 9M16 3c0 5-8 5-8 9',
  question: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.7M12 17h.01',
  alarm: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v6M12 16.5h.01',
  flask: 'M9 3h6M10 3v6l-5 10h14l-5-10V3M7 15h10',
  web: 'M12 3l2 9-2 9-2-9zM3 12h18M5 6l14 12M19 6L5 18',
  pulse: 'M3 12h4l2-5 4 10 2-5h6',
} as const

export type PlainIconName = keyof typeof PATHS

type PlainIconProps = {
  name: PlainIconName
  size?: number
}

function PlainIcon({ name, size = 24 }: PlainIconProps) {
  return (
    <svg
      className="plain-icon"
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={PATHS[name]} />
    </svg>
  )
}

export default PlainIcon
