type BrandMarkProps = {
  size?: number
}

// AthenaSec's Athena emblem (white on transparent). Decorative: the adjacent wordmark carries the name.
function BrandMark({ size = 34 }: BrandMarkProps) {
  return (
    <img
      className="brand-mark"
      src="/athenasec-logo.png"
      width={size}
      height={size}
      alt=""
      aria-hidden="true"
      draggable={false}
    />
  )
}

export default BrandMark