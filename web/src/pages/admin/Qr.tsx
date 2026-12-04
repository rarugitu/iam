// A QR code for an enrollment or re-enroll link (PRD §5.2, §5.7), drawn as
// an SVG path from lean-qr's module matrix. lean-qr is the one QR encoder
// the PRD §7 allowlist permits; only admin pages import this file, so it
// lands in an admin chunk, never in the login route. No inline style or
// data: URI (CSP, PRD §6): colours are SVG presentation attributes, and the
// code is always dark on white with a 4-module quiet zone so phones read it
// in dark mode too.
import { generate } from "lean-qr";
import { useMemo } from "react";

const quiet = 4;

type Props = { text: string; label: string };

export function Qr({ text, label }: Props) {
  const [size, path] = useMemo(() => {
    const code = generate(text);
    let d = "";
    for (let y = 0; y < code.size; y++) {
      for (let x = 0; x < code.size; x++) {
        if (code.get(x, y)) {
          d += `M${x + quiet} ${y + quiet}h1v1h-1z`;
        }
      }
    }
    return [code.size + 2 * quiet, d];
  }, [text]);
  return (
    <svg className="qr" viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label} shapeRendering="crispEdges">
      <rect width={size} height={size} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}
