import { useEffect, useRef } from 'react'

export type AthenaMood = 'calm' | 'alert' | 'happy'

type AthenaAvatarProps = {
  mood?: AthenaMood
  size?: number
}

const MAX_GAZE = 1.4

/*
  Athena, the Visual mode's guide and the face of the Athena assistant:
  the war goddess, not a mascot. Corinthian helmet pushed up, crest,
  bronze cuirass with the gorgon aegis, spear at her shoulder, and the
  gleaming eyes Homer gave her. Decorative: what she "says" is in the
  speech bubble beside her.

  Her eyes follow the pointer, she blinks now and then, her crest moves
  in the wind, and her mood follows the defence: calm, alert (attacks
  still moving: brows lower, eyes burn) or happy (a faint smile).
*/
function AthenaAvatar({ mood = 'calm', size = 120 }: AthenaAvatarProps) {
  const ref = useRef<SVGSVGElement>(null)

  // Eyes look toward the pointer; one write per frame at most
  useEffect(() => {
    const svg = ref.current
    if (!svg || window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      return undefined
    }

    let frame = 0
    let pointer: { x: number; y: number } | null = null

    function look() {
      frame = 0
      if (!svg || !pointer) return
      const box = svg.getBoundingClientRect()
      const dx = pointer.x - (box.left + box.width / 2)
      const dy = pointer.y - (box.top + box.height * 0.52)
      const distance = Math.hypot(dx, dy) || 1
      const reach = Math.min(distance / 80, MAX_GAZE)
      svg.style.setProperty('--gaze-x', `${(dx / distance) * reach}px`)
      svg.style.setProperty('--gaze-y', `${(dy / distance) * reach * 0.6}px`)
    }

    function onMove(event: PointerEvent) {
      pointer = { x: event.clientX, y: event.clientY }
      if (!frame) frame = requestAnimationFrame(look)
    }

    window.addEventListener('pointermove', onMove, { passive: true })
    return () => {
      window.removeEventListener('pointermove', onMove)
      cancelAnimationFrame(frame)
    }
  }, [])

  return (
    <svg
      ref={ref}
      className={`athena athena-${mood}`}
      viewBox="0 0 120 132"
      width={size}
      height={(size * 132) / 120}
      aria-hidden="true"
      focusable="false"
    >
      <circle className="athena-halo" cx="60" cy="70" r="56" />

      <g className="athena-bob">
        {/* Her spear, behind her right shoulder */}
        <path className="athena-spear" d="M99 132 L95 14" />
        <path className="athena-spear-tip" d="M94.6 2 L99 15 L91.4 15.4 Z" />

        {/* Long dark hair, a braid falling over one shoulder */}
        <path className="athena-hair" d="M37 56 C27 76 26 104 31 126 L89 126 C94 104 93 76 83 56 Z" />
        <path className="athena-braid" d="M41 92 C38 100 39 108 42 116 M44 92 C41 100 42 108 45 116" />

        {/* Neck */}
        <path className="athena-skin" d="M53 88 h14 l2 15 h-18 z" />
        <path className="athena-shade" d="M53 92 C57 95 63 95 67 92 L67 96 C63 98 57 98 53 96 Z" />

        {/* Bronze cuirass, pauldrons, the aegis collar and the gorgon at its heart */}
        <path className="athena-armor" d="M16 132 C18 113 31 104 49 102 L71 102 C89 104 102 113 104 132 Z" />
        <path className="athena-armor-line" d="M60 108 V132 M44 118 C50 122 70 122 76 118" />
        <ellipse className="athena-pauldron" cx="29" cy="114" rx="15" ry="8.5" transform="rotate(-22 29 114)" />
        <ellipse className="athena-pauldron" cx="91" cy="114" rx="15" ry="8.5" transform="rotate(22 91 114)" />
        <path className="athena-aegis" d="M38 103 C45 113 75 113 82 103 L77 100 C71 107 49 107 43 100 Z" />
        <g className="athena-gorgon">
          <circle cx="60" cy="117" r="6.4" />
          <path d="M60 110.6 v-3 M66.4 117 h3 M53.6 117 h-3 M64.5 112.5 l2.2 -2.2 M55.5 112.5 l-2.2 -2.2 M64.5 121.5 l2.2 2.2 M55.5 121.5 l-2.2 2.2" />
        </g>

        {/* Face: a long oval, a firm jaw, high cheekbones */}
        <path className="athena-skin" d="M60 46 C72 46 80 56 80 69 C80 83 72 95 60 97 C48 95 40 83 40 69 C40 56 48 46 60 46 Z" />
        <path className="athena-shade-line" d="M43.5 77 C46 83 49 86 53 88 M76.5 77 C74 83 71 86 67 88" />
        <path className="athena-shade-line" d="M60.5 72 L58.6 80.5 L61.6 81.4" />

        {/* Eyes: almond, lined, with the gleaming grey-blue irises Homer gave her */}
        <g className="athena-eye">
          <path className="athena-eye-white" d="M46 71 C49 67.8 54.5 67.8 57.5 71 C54.5 73.4 49 73.4 46 71 Z" />
          <g className="athena-pupil">
            <circle className="athena-iris" cx="51.8" cy="70.9" r="2.5" />
            <circle className="athena-pupil-dot" cx="51.8" cy="70.9" r="1.1" />
          </g>
          <path className="athena-liner" d="M45 70.6 C49 66.6 55 66.6 58.3 70.4 M45 70.6 L42.2 68.8" />
          <path className="athena-lid" d="M45 70.6 C49 66.6 55 66.6 58.3 70.4 C55 73.8 49 73.8 45 70.6 Z" />
        </g>
        <g className="athena-eye">
          <path className="athena-eye-white" d="M62.5 71 C65.5 67.8 71 67.8 74 71 C71 73.4 65.5 73.4 62.5 71 Z" />
          <g className="athena-pupil">
            <circle className="athena-iris" cx="68.2" cy="70.9" r="2.5" />
            <circle className="athena-pupil-dot" cx="68.2" cy="70.9" r="1.1" />
          </g>
          <path className="athena-liner" d="M61.7 70.4 C65 66.6 71 66.6 75 70.6 M75 70.6 L77.8 68.8" />
          <path className="athena-lid" d="M61.7 70.4 C65 66.6 71 66.6 75 70.6 C71 73.8 65 73.8 61.7 70.4 Z" />
        </g>

        {/* Stern brows, angled toward the nose */}
        <path className="athena-brow" d="M43.5 63.5 C48 62 53 62.6 57 65.6 M76.5 63.5 C72 62 67 62.6 63 65.6" />

        {/* Lips: set firm; a faint smile only when all is well */}
        <path className="athena-lips" d="M54 87 C57 85.4 63 85.4 66 87 C63 89.6 57 89.6 54 87 Z" />
        <path className="athena-smile" d="M53.6 86.6 C57 89.4 63 89.4 66.4 86.6" />

        {/* The crest, front to back along the helmet's ridge; it moves in the wind */}
        <g className="athena-crest">
          <path
            className="athena-crest-plume"
            d="M41 37 C37 17 51 2 70 2 C88 2 100 14 102 30 C104 44 98 56 90 64 C88 48 82 36 70 32 C58 28 48 30 41 37 Z"
          />
          <path className="athena-crest-lines" d="M47 27 L51 14 M55 22 L59 8 M64 20 L67 5 M73 21 L77 7 M82 25 L88 13 M88 33 L96 24 M91 43 L99 38" />
        </g>

        {/* The Corinthian helmet, pushed up the way she wears it */}
        <path className="athena-helmet" d="M34 58 C33 38 44 26 60 26 C76 26 87 38 86 58 C80 52 71 49 60 49 C49 49 40 52 34 58 Z" />
        <path className="athena-helmet" d="M34 56 C31 66 33 76 38 82 C40 72 40 62 42 54 Z" />
        <path className="athena-helmet" d="M86 56 C89 66 87 76 82 82 C80 72 80 62 78 54 Z" />
        <path className="athena-helmet-eyes" d="M44 42 C47.5 38.6 53 38.6 56.5 42 C53 44.4 47.5 44.4 44 42 Z M63.5 42 C67 38.6 72.5 38.6 76 42 C72.5 44.4 67 44.4 63.5 42 Z" />
        <path className="athena-helmet-eyes" d="M58.5 40 h3 v11 l-1.5 2.6 l-1.5 -2.6 z" />
        <path className="athena-helmet-trim" d="M35 57 C44 51.4 52 49.6 60 49.6 C68 49.6 76 51.4 85 57" />
        <path className="athena-helmet-shine" d="M42 38 C45 32 51 29 57 28.6" />
      </g>
    </svg>
  )
}

export default AthenaAvatar
