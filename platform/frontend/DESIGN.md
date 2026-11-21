# AthenaSec design system

## Concept Card
```
Idea:        Athena has two faces: the owl that watches at night, and the aegis that shields by day.
Metaphor:    Night watch (Technical) and the marble of the Parthenon in daylight (Visual).
Signature:   The mode switch. The page re-paints from the toggle outward in a circular reveal,
             night to marble. In Visual mode the dashboard becomes the Aegis: concentric rings
             (Internet, Perimeter, Internal, Endpoints) with each attack placed on the ring it
             reached, and the admin dashboard becomes a Parthenon whose columns are services.
Emotion:     Technical: calm vigilance. Visual: clarity, "I can see the whole defence at once".
Motion verb: Technical: scan (a slow gaze sweep). Visual: rise and settle like stone.
Screenshot:  The Aegis with three active threats pulsing on the outer rings and the owl at the centre.
```

Anchor: Ancient Greek painted marble used **Egyptian blue**, the first synthetic pigment. It glows under infrared, which is how researchers find traces of it on the Parthenon that the eye cannot see. A SOC does the same with threats. Egyptian blue is the accent in both modes.

## Modes
`<html data-mode="technical|visual">`, stored in localStorage `athenasec-view-mode`, set before first paint by `src/hooks/useViewMode.ts`. Toggle: `ModeToggle` in the top bar and on the sign-in screen.

| | Technical (default) | Visual |
|---|---|---|
| Ground | Night graphite `#0C0E14` | Cool marble `#ECEEF1` |
| Surface | `#191C27` cards, 12px radius | White cards, 20px radius |
| Ink | `#F5F6FC` / `#CDD0DD` | `#0E1220` / `#2C3344` |
| Accent | Egyptian blue, luminous `#6F86FF` | Egyptian blue, pigment `#2741C4` |
| Display type | Manrope Variable 600 | Bodoni Moda (inscription contrast) |
| Data type | IBM Plex Mono | Manrope (mono switched off) |
| Identifiers | Shown (IDs, routes, IPs) | Hidden where a sentence carries the meaning |
| Dashboard | Attack-path map, posture, queue | Aegis rings (analyst), Parthenon of services (admin) |

Severity tones (`--tone-*`) keep their meaning in both modes; Visual uses light pairs that pass AA on white.

## Shell
No sidebar column and no top bar band (`src/styles/shell.css`, loaded last). The top bar's pieces float as separate blurred pills: brand and status left; search, mode, theme, alerts and account right. The main navigation is a floating dock at the bottom, with Athena raised in its middle as the way home (Overview). Technical: a tight strip with short monospace labels. Visual: a rounder, larger pill with everyday labels. Phones: the dock spans the bottom with icons only; there is no hamburger or drawer. Each dock link carries its full name and badge count as its accessible name.

## Themes
`<html data-theme="dark|light">`, independent of mode, stored as `athenasec-theme` (default dark). Four looks: Technical dark (night graphite), Technical light (drafting paper with a blue grid), Visual light (marble), Visual dark (marble by moonlight on Aegean navy). Mode sets type, shape, density and content; theme sets colour.

## Visual mode for non-specialists
- Athena (`AthenaAvatar`), the face of the Athena assistant, is the guide: Corinthian helmet pushed up, Egyptian-blue crest and aegis collar. Her eyes follow the pointer, she blinks, her crest sways, and her mood follows the defence (calm, alert, happy). `AthenaGuide` puts a one-line tip from `athenaGuideData.ts` at the top of every page. When the chatbot ships, she is its avatar and opener.
- Homes (`VisualAnalystHome`, `VisualAdminHome`) replace the consoles: Athena's greeting with one sentence and one button, pastel answer tiles (`--fun-*` tokens), the shield or the temple, then a short list.
- Plain words from `plainLanguageData.ts`; drawn attack pictures from `AttackGlyph`. No IDs, routes or tables on the homes; the kill switch is hidden.
- Motion is springy (`--spring`) for hovers and entrances; reduced motion turns it all off.

## Details
- Meander (Greek key) rule under page titles and on the sign-in panel: a repeated SVG background, decorative only.
- Owl's gaze: the login radar and the Aegis carry a slow conic sweep (8 s), the only idle motion.

## Motion
- One ease: `cubic-bezier(.2, .7, .1, 1)`. Small 160 ms, cards 520 ms, scenes 900 ms. Stagger 60 ms.
- Mode switch: View Transitions API, circle clip from the toggle, 700 ms.
- Visual mode: cards rise 14px and settle on page load; Aegis markers travel in from beyond the outer ring to the ring they reached; columns rise from the stylobate one after another; active threats ripple.
- `prefers-reduced-motion: reduce`: every animation and the reveal are off; content is fully visible.
- Animate only transform, opacity and clip-path.
