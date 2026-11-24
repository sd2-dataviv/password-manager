import { useEffect, useState } from 'react';
import { DEFAULT_GENERATOR_OPTIONS, generatePassword, type GeneratorOptions } from '../lib/passwordTools';
import { Icon } from './Icon';

const PREFS_KEY = 'pm.generator';

function loadPrefs(): GeneratorOptions {
  try {
    const saved = JSON.parse(localStorage.getItem(PREFS_KEY) ?? 'null') as Partial<GeneratorOptions> | null;
    return { ...DEFAULT_GENERATOR_OPTIONS, ...saved };
  } catch {
    return DEFAULT_GENERATOR_OPTIONS;
  }
}

const TOGGLES: { key: keyof Omit<GeneratorOptions, 'length' | 'excludeAmbiguous'>; label: string }[] = [
  { key: 'upper', label: 'A–Z' },
  { key: 'lower', label: 'a–z' },
  { key: 'digits', label: '0–9' },
  { key: 'symbols', label: '!@#' },
];

export function PasswordGenerator({ onGenerate }: { onGenerate: (password: string) => void }) {
  const [options, setOptions] = useState<GeneratorOptions>(loadPrefs);

  const generate = (opts: GeneratorOptions) => onGenerate(generatePassword(opts));

  useEffect(() => {
    generate(options);
    // Generate once when the panel opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const update = (patch: Partial<GeneratorOptions>) => {
    const next = { ...options, ...patch };
    if (!next.lower && !next.upper && !next.digits && !next.symbols) return; // keep at least one set
    setOptions(next);
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(next));
    } catch {
      /* preferences are optional */
    }
    generate(next);
  };

  return (
    <div className="generator">
      <div className="generator-row">
        <label htmlFor="gen-length">Length</label>
        <input
          id="gen-length"
          type="range"
          min={8}
          max={64}
          value={options.length}
          onChange={(e) => update({ length: Number(e.target.value) })}
        />
        <output htmlFor="gen-length" className="generator-length">
          {options.length}
        </output>
      </div>
      <div className="generator-row generator-toggles">
        {TOGGLES.map(({ key, label }) => (
          <label key={key} className="chip-toggle">
            <input type="checkbox" checked={options[key]} onChange={(e) => update({ [key]: e.target.checked })} />
            <span>{label}</span>
          </label>
        ))}
        <label className="chip-toggle" title="Avoid characters like I, l, 1, O, 0">
          <input
            type="checkbox"
            checked={options.excludeAmbiguous}
            onChange={(e) => update({ excludeAmbiguous: e.target.checked })}
          />
          <span>No look-alikes</span>
        </label>
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => generate(options)}>
          <Icon name="refresh" /> Regenerate
        </button>
      </div>
    </div>
  );
}
