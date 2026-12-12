import { request, allowHost } from '../util/net.js';

// Bring your own model. Keys are read from the environment at call time and
// are never written to disk, logs, reports or the console.
export const PROVIDERS = {
  anthropic: {
    label: 'Anthropic',
    keyEnv: 'ANTHROPIC_API_KEY',
    baseUrl: 'https://api.anthropic.com',
    defaultModel: 'claude-sonnet-5-5',
  },
  openai: {
    label: 'OpenAI',
    keyEnv: 'OPENAI_API_KEY',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-5-mini',
  },
  gemini: {
    label: 'Google Gemini',
    keyEnv: 'GEMINI_API_KEY',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    defaultModel: 'gemini-2.5-flash',
  },
  openrouter: {
    label: 'OpenRouter',
    keyEnv: 'OPENROUTER_API_KEY',
    baseUrl: 'https://openrouter.ai/api/v1',
    defaultModel: 'anthropic/claude-sonnet-4.5',
    openaiCompatible: true,
  },
  groq: {
    label: 'Groq',
    keyEnv: 'GROQ_API_KEY',
    baseUrl: 'https://api.groq.com/openai/v1',
    defaultModel: 'llama-3.3-70b-versatile',
    openaiCompatible: true,
  },
  mistral: {
    label: 'Mistral',
    keyEnv: 'MISTRAL_API_KEY',
    baseUrl: 'https://api.mistral.ai/v1',
    defaultModel: 'mistral-large-latest',
    openaiCompatible: true,
  },
  deepseek: {
    label: 'DeepSeek',
    keyEnv: 'DEEPSEEK_API_KEY',
    baseUrl: 'https://api.deepseek.com/v1',
    defaultModel: 'deepseek-chat',
    openaiCompatible: true,
  },
  ollama: {
    label: 'Ollama (local)',
    keyEnv: null,
    baseUrl: 'http://127.0.0.1:11434/v1',
    defaultModel: 'qwen2.5-coder:14b',
    openaiCompatible: true,
    local: true,
  },
  lmstudio: {
    label: 'LM Studio (local)',
    keyEnv: null,
    baseUrl: 'http://127.0.0.1:1234/v1',
    defaultModel: 'local-model',
    openaiCompatible: true,
    local: true,
  },
  'openai-compatible': {
    label: 'Any OpenAI-compatible endpoint (set NEMESIS_BASE_URL)',
    keyEnv: 'NEMESIS_API_KEY',
    baseUrl: '',
    defaultModel: '',
    openaiCompatible: true,
  },
};

export function detectProvider(cfg) {
  if (cfg.provider && cfg.provider !== 'auto') {
    if (!PROVIDERS[cfg.provider]) throw new Error(`unknown provider "${cfg.provider}". Run: nemesis models`);
    return cfg.provider;
  }
  for (const id of ['anthropic', 'openai', 'gemini', 'openrouter', 'groq', 'mistral', 'deepseek']) {
    if (process.env[PROVIDERS[id].keyEnv]) return id;
  }
  if (process.env.NEMESIS_BASE_URL) return 'openai-compatible';
  return null;
}

export class Model {
  constructor(cfg) {
    const id = detectProvider(cfg);
    if (!id) {
      this.available = false;
      return;
    }
    const p = PROVIDERS[id];
    this.id = id;
    this.provider = p;
    this.model = cfg.model || p.defaultModel;
    this.baseUrl = (cfg.baseUrl || p.baseUrl || '').replace(/\/$/, '');
    if (!this.baseUrl) throw new Error(`provider ${id} needs NEMESIS_BASE_URL`);
    if (!this.model) throw new Error(`provider ${id} needs a model: set NEMESIS_MODEL or --model`);
    this.available = true;
    this.usage = { calls: 0, inputTokens: 0, outputTokens: 0 };
    allowHost(this.baseUrl);
  }

  label() {
    return this.available ? `${this.provider.label} · ${this.model}` : 'no model connected';
  }

  key() {
    const env = this.provider.keyEnv;
    if (!env) return '';
    const k = process.env[env];
    // Self-hosted OpenAI-compatible servers (vLLM, LiteLLM, Ollama behind a proxy) often need no key.
    if (!k && (this.id === 'openai-compatible' || /^http:\/\/(127\.0\.0\.1|localhost)/.test(this.baseUrl))) return '';
    if (!k) throw new Error(`${env} is not set`);
    return k;
  }

  // messages: [{role:'user'|'assistant', content}], system: string
  async chat({ system, messages, maxTokens = 2000, temperature = 0 }) {
    if (!this.available) throw new Error('no model connected. Set ANTHROPIC_API_KEY or OPENAI_API_KEY (see: nemesis models)');
    this.usage.calls++;
    if (this.id === 'anthropic') return this.#anthropic({ system, messages, maxTokens, temperature });
    if (this.id === 'gemini') return this.#gemini({ system, messages, maxTokens, temperature });
    return this.#openai({ system, messages, maxTokens, temperature });
  }

  async #anthropic({ system, messages, maxTokens, temperature }) {
    const res = await request(`${this.baseUrl}/v1/messages`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': this.key(),
        'anthropic-version': '2023-06-01',
      },
      body: { model: this.model, system, messages, max_tokens: maxTokens, temperature },
      timeoutMs: 180000,
    });
    if (!res.ok) throw apiError('Anthropic', res);
    const d = res.data;
    this.usage.inputTokens += d.usage?.input_tokens || 0;
    this.usage.outputTokens += d.usage?.output_tokens || 0;
    return (d.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('');
  }

  async #openai({ system, messages, maxTokens, temperature }) {
    const headers = { 'content-type': 'application/json' };
    const key = this.key();
    if (key) headers.authorization = `Bearer ${key}`;
    const body = {
      model: this.model,
      messages: [...(system ? [{ role: 'system', content: system }] : []), ...messages],
    };
    // Newer OpenAI reasoning models reject temperature and max_tokens.
    if (this.id === 'openai') body.max_completion_tokens = maxTokens;
    else {
      body.max_tokens = maxTokens;
      body.temperature = temperature;
    }
    const res = await request(`${this.baseUrl}/chat/completions`, { method: 'POST', headers, body, timeoutMs: 180000 });
    if (!res.ok) throw apiError(this.provider.label, res);
    const d = res.data;
    this.usage.inputTokens += d.usage?.prompt_tokens || 0;
    this.usage.outputTokens += d.usage?.completion_tokens || 0;
    return d.choices?.[0]?.message?.content || '';
  }

  async #gemini({ system, messages, maxTokens, temperature }) {
    const res = await request(`${this.baseUrl}/models/${encodeURIComponent(this.model)}:generateContent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': this.key() },
      body: {
        systemInstruction: system ? { parts: [{ text: system }] } : undefined,
        contents: messages.map((m) => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] })),
        generationConfig: { maxOutputTokens: maxTokens, temperature },
      },
      timeoutMs: 180000,
    });
    if (!res.ok) throw apiError('Gemini', res);
    const d = res.data;
    this.usage.inputTokens += d.usageMetadata?.promptTokenCount || 0;
    this.usage.outputTokens += d.usageMetadata?.candidatesTokenCount || 0;
    return (d.candidates?.[0]?.content?.parts || []).map((p) => p.text || '').join('');
  }
}

function apiError(name, res) {
  const msg = typeof res.data === 'object' ? res.data?.error?.message || JSON.stringify(res.data).slice(0, 300) : String(res.data).slice(0, 300);
  return new Error(`${name} API error ${res.status}: ${msg}`);
}

// Pull the first JSON object out of a model reply (tolerates code fences and prose).
export function extractJson(text) {
  if (!text) return null;
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/);
  const candidates = [fenced && fenced[1], text];
  for (const c of candidates) {
    if (!c) continue;
    const start = c.indexOf('{');
    if (start < 0) continue;
    let depth = 0;
    let inStr = false;
    let esc = false;
    for (let i = start; i < c.length; i++) {
      const ch = c[i];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === '"') inStr = false;
        continue;
      }
      if (ch === '"') inStr = true;
      else if (ch === '{') depth++;
      else if (ch === '}' && --depth === 0) {
        try {
          return JSON.parse(c.slice(start, i + 1));
        } catch {
          break;
        }
      }
    }
  }
  return null;
}
