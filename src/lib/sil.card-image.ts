// Draws one card as a picture, in the look of the page. It is drawn from the card itself and not from the page, so what the visitor
// uses can never be on it.
import { linksOf, readLine, severityText, severityWord, SITE, type Card } from "./sil.card";

const SANS = '"IBM Plex Sans", system-ui, sans-serif';
const MONO = '"IBM Plex Mono", ui-monospace, monospace';
// The colours of styles.css as hex: not every browser reads oklch on a canvas.
const RED = "#bc2a17", INK = "#201c19", GREY = "#564e49", LINE = "#dcd6d2", EMPTY = "#a49d99", PAPER = "#ffffff";
const LEVEL: Record<string, string> = { low: "#ceb75b", medium: "#e29a2c", high: "#dd6300", critical: RED };
const STEPS = ["low", "medium", "high", "critical"];

const WIDTH = 420;
const SCALE = 3;
const EDGE = 18;      // white around the frame
const PAD = 20;       // from the frame to the text
const LEFT = EDGE + PAD;
const INNER = WIDTH - 2 * LEFT;
const LONG = 420;       // a value longer than this is cut on the picture; the text and the Markdown hold all of it
const MAX_LINES = 12;
const MAX_PIXELS = 14_000_000;      // a phone draws nothing on a larger canvas

type Pen = CanvasRenderingContext2D;

/** Breaks a text into lines. A word that is wider than the line is cut. */
export function linesOf(pen: { measureText: (text: string) => { width: number } }, text: string, width: number): string[] {
  const out: string[] = [];
  let line = "";
  for (const word of text.split(/\s+/).filter(Boolean)) {
    const longer = line ? `${line} ${word}` : word;
    if (pen.measureText(longer).width <= width) {
      line = longer;
      continue;
    }
    if (line) out.push(line);
    line = word;
    while (pen.measureText(line).width > width && line.length > 1) {
      let cut = line.length - 1;
      while (cut > 1 && pen.measureText(line.slice(0, cut)).width > width) cut -= 1;
      out.push(line.slice(0, cut));
      line = line.slice(cut);
    }
  }
  return line ? [...out, line] : out;
}

function write(pen: Pen, text: string, y: number, { font, color = INK, height, x = LEFT, width = INNER, align = "left" }: { font: string; color?: string; height: number; x?: number; width?: number; align?: CanvasTextAlign }): number {
  pen.font = font;
  pen.fillStyle = color;
  pen.textAlign = align;
  pen.textBaseline = "alphabetic";
  const lines = linesOf(pen, text, width);
  lines.forEach((line, i) => pen.fillText(line, x, y + height * i + height * 0.74));
  return y + height * lines.length;
}

function stroke(pen: Pen, color: string, width: number, dash: number[], path: (pen: Pen) => void): void {
  pen.strokeStyle = color;
  pen.lineWidth = width;
  pen.lineCap = dash.length > 0 ? "round" : "butt";
  pen.setLineDash(dash);
  pen.beginPath();
  path(pen);
  pen.stroke();
  pen.setLineDash([]);
}

const rule = (pen: Pen, y: number) => stroke(pen, LINE, 1, [], (p) => { p.moveTo(LEFT, y + 0.5); p.lineTo(LEFT + INNER, y + 0.5); });

/** Capitals with air between them. Not every browser can space letters on a canvas, so they are set one by one. */
function tag(pen: Pen, text: string, y: number, side: "left" | "right"): void {
  pen.font = `500 10.5px ${MONO}`;
  pen.fillStyle = GREY;
  pen.textAlign = "left";
  const letters = text.toUpperCase().split("");
  const step = pen.measureText("M").width + 0.8;
  const start = side === "left" ? LEFT : LEFT + INNER - step * letters.length;
  letters.forEach((letter, i) => pen.fillText(letter, start + step * i, y));
}

/** The records on a line, as in RecordTrail.tsx: solid between equal ones, dotted red to what differs. */
function trail(pen: Pen, records: NonNullable<Card["records"]>, y: number): number {
  const column = Math.min(INNER / records.length, 128);
  const left = LEFT + (INNER - column * records.length) / 2;
  const middle = y + 34;
  const at = (i: number) => left + column * (i + 0.5);
  records.forEach((r, i) => {
    const marked = r.state !== "same";
    const color = marked ? RED : GREY;
    if (i > 0) {
      const broken = marked || records[i - 1]?.state === "unseen";
      stroke(pen, broken ? RED : GREY, broken ? 1.3 : 1, broken ? [0.1, 4.6] : [], (p) => { p.moveTo(at(i - 1) + 20, middle); p.lineTo(at(i) - 20, middle); });
    }
    stroke(pen, color, 1.1, r.state === "unseen" ? [2.4, 3] : [], (p) => p.rect(at(i) - 14, middle - 19, 28, 38));
    if (r.state === "unseen") stroke(pen, color, 1.1, [], (p) => { p.moveTo(at(i) - 5, middle); p.lineTo(at(i) + 5, middle); });
    else {
      stroke(pen, color, 1.1, [], (p) => { for (const [dy, end] of [[-9.5, 7], [-3.5, 7], [2.5, 2]] as const) { p.moveTo(at(i) - 8, middle + dy); p.lineTo(at(i) + end, middle + dy); } });
      stroke(pen, color, 1.1, [], (p) => p.arc(at(i) + 8, middle + 12, 2.4, 0, Math.PI * 2));
    }
  });
  return Math.max(...records.map((r, i) => {
    const marked = r.state !== "same";
    const place = { height: 17, x: at(i), width: column - 6, align: "center" } as const;
    const below = write(pen, r.name, middle + 34, { ...place, font: `${marked ? 600 : 400} 12.5px ${SANS}`, color: marked ? RED : INK });
    return write(pen, r.value, below, { ...place, font: `400 12px ${SANS}`, color: marked ? RED : GREY });
  }));
}

function severity(pen: Pen, rating: string | null, y: number): number {
  const word = severityWord(rating);
  const level = STEPS.indexOf(word);
  STEPS.forEach((_, i) => {
    const on = i <= level;
    pen.fillStyle = on ? (LEVEL[word] ?? EMPTY) : PAPER;
    pen.fillRect(LEFT + i * 31, y + 6, 28, 8);
    if (!on) stroke(pen, EMPTY, 1, [], (p) => p.rect(LEFT + i * 31 + 0.5, y + 6.5, 27, 7));
  });
  return write(pen, severityText(rating), y, { font: `600 14px ${SANS}`, height: 20, x: LEFT + 136, width: INNER - 136 });
}

/** Draws the whole card and gives its height. The first round, on a small canvas, only measures. */
export function paint(pen: Pen, c: Card, height: number): number {
  pen.fillStyle = PAPER;
  pen.fillRect(0, 0, WIDTH, height);
  let y = EDGE + 25;
  tag(pen, c.tag, y, "left");
  tag(pen, c.day, y, "right");
  y += 13;
  rule(pen, y);
  y += 8;
  if (c.records && c.records.length > 0) y = trail(pen, c.records, y) + 4;
  y = write(pen, c.title, y + 10, { font: `600 19px ${SANS}`, height: 25.5 }) + 9;
  if (c.rating !== undefined) y = severity(pen, c.rating, y) + 6;
  for (const { label, lines } of c.rows) {
    y = write(pen, label, y + 9, { font: `600 14.5px ${SANS}`, height: 21 });
    const listed = lines.length > 1;
    for (const line of lines.slice(0, MAX_LINES)) {
      if (listed) { pen.fillStyle = RED; pen.fillRect(LEFT, y + 9, 5, 1.5); }
      const text = line.length > LONG ? `${line.slice(0, LONG).trimEnd()}… (cut here)` : line;
      y = write(pen, text, y, { font: `400 14.5px ${SANS}`, height: 21.5, ...(listed ? { x: LEFT + 13, width: INNER - 13 } : {}) }) + (listed ? 2 : 0);
    }
    if (lines.length > MAX_LINES) y = write(pen, `And ${lines.length - MAX_LINES} more.`, y, { font: `400 14.5px ${SANS}`, height: 21.5, color: GREY });
  }
  y += 16;
  rule(pen, y);
  y += 11;
  const small = { font: `400 11.5px ${SANS}`, height: 16.5, color: GREY };
  if (c.limit) y = write(pen, c.limit, y, small) + 3;
  const links = linksOf(c).length;
  y = write(pen, `${readLine(c)}${links > 0 ? ` ${links} ${links === 1 ? "source" : "sources"} with links: copy the card as text.` : ""}`, y, small);
  y = write(pen, `Project SIL · ${SITE}`, y + 7, { font: `600 12.5px ${SANS}`, height: 18 });
  const bottom = y + 13;
  stroke(pen, LINE, 1, [], (p) => p.rect(EDGE + 0.5, EDGE + 0.5, WIDTH - 2 * EDGE - 1, bottom - EDGE - 1));
  stroke(pen, RED, 1.5, [], (p) => {
    p.moveTo(EDGE + 0.5, EDGE + 13); p.lineTo(EDGE + 0.5, EDGE + 0.5); p.lineTo(EDGE + 13, EDGE + 0.5);
    p.moveTo(WIDTH - EDGE - 13, bottom - 0.5); p.lineTo(WIDTH - EDGE - 0.5, bottom - 0.5); p.lineTo(WIDTH - EDGE - 0.5, bottom - 13);
  });
  return Math.ceil(bottom + EDGE);
}

/** The card as a PNG, three times as sharp as on the page. */
export async function cardImage(c: Card): Promise<Blob> {
  // The picture must not wait for a font that does not come: the next one in the list is used then.
  await Promise.all([`400 14px ${SANS}`, `600 14px ${SANS}`, `500 10px ${MONO}`].map((font) => document.fonts.load(font).catch(() => [])));
  const canvas = document.createElement("canvas");
  const pen = canvas.getContext("2d");
  if (!pen) throw new Error("This browser cannot draw a picture");
  const height = paint(pen, c, 0);
  const scale = Math.min(SCALE, Math.sqrt(MAX_PIXELS / (WIDTH * height)));
  canvas.width = Math.floor(WIDTH * scale);
  canvas.height = Math.floor(height * scale);
  pen.scale(scale, scale);
  paint(pen, c, height);
  return new Promise((resolve, reject) => canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("The picture is empty"))), "image/png"));
}
