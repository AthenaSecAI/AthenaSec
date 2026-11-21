import type { CSSProperties } from 'react'

type BrandMarkProps = {
  size?: number
  className?: string
}

/*
  The AthenaSec medallion: Athena in profile with spear and olive branch,
  ringed by a Greek key. Three layers cut from the supplied artwork (the
  disk, the key ring and the portrait), each a mask filled with theme
  colours, so the mark is Egyptian blue and marble in every look and its
  parts can move on their own (the ring turns on hover and in the intro).
  Decorative: the wordmark beside it carries the name.
*/
function BrandMark({ size = 30, className = '' }: BrandMarkProps) {
  return (
    <span
      className={`brand-mark ${className}`.trim()}
      style={{ '--mark-size': `${size}px` } as CSSProperties}
      aria-hidden="true"
    >
      <span className="brand-layer brand-disk" />
      <span className="brand-layer brand-ring" />
      <span className="brand-layer brand-portrait" />
    </span>
  )
}

export default BrandMark
