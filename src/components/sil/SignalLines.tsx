const wave = (y: number) => `M-100,${y} Q250,${y - 26} 600,${y} T1300,${y}`;

/** Fine lines behind the start screens. One line follows the others and then leaves them: a copy that fell behind. */
export function SignalLines() {
  return (
    <svg className="signal-lines" viewBox="0 0 1200 800" preserveAspectRatio="none" aria-hidden="true">
      {[0, 1, 2, 3, 4, 5, 6].map((i) => (
        <path key={`d${i}`} d={`M${-150 + i * 210},0 Q${20 + i * 210},400 ${130 + i * 210},800`} />
      ))}
      <g>
        {[470, 540, 610, 680, 750].map((y) => (
          <path key={y} d={wave(y)} />
        ))}
        <path className="astray" d="M-100,613 Q250,587 600,613 C800,628 900,640 1000,662 S1200,700 1300,704" />
      </g>
    </svg>
  );
}
