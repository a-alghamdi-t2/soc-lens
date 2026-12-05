// The glowing background: light beam, faint stars and a corner of code characters.
function codeRain(seed) {
  let x = seed;
  const rnd = () => { x = (x * 1103515245 + 12345) % 2147483648; return x / 2147483648; };
  const chars = '0123456789ABCDEFabcdef#:+-=*<>';
  const lines = [];
  for (let i = 0; i < 48; i++) {
    const words = [];
    const n = 10 + Math.floor(rnd() * 12);
    for (let w = 0; w < n; w++) {
      let word = '';
      const len = 1 + Math.floor(rnd() * 3);
      for (let c = 0; c < len; c++) word += chars[Math.floor(rnd() * chars.length)];
      words.push(word);
    }
    lines.push(words.join(' '));
  }
  return lines.join('\n');
}

const RIGHT = codeRain(7);
const LEFT = codeRain(11);

export default function Background({ both = false }) {
  return (
    <>
      <div className="bg-beam" aria-hidden="true" />
      <div className="bg-stars" aria-hidden="true" />
      <div className="bg-rain" aria-hidden="true">{RIGHT}</div>
      {both && <div className="bg-rain left" aria-hidden="true">{LEFT}</div>}
    </>
  );
}
