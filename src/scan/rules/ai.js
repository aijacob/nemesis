// AI application, agent and MCP risks (OWASP Top 10 for LLM Applications 2025: LLM01 to LLM10).
const JS = ['js', 'ts'];
const PYJS = ['py', 'js', 'ts'];
const LLM_CALL = String.raw`(?:chat\.completions\.create|messages\.create|responses\.create|generateContent|generate_content|completion\s*\(|ChatCompletion\.create|invoke\s*\(|\.chat\s*\(|generateText|streamText|ollama\.chat)`;

export default [
  // ---------- LLM01 Prompt injection ----------
  {
    id: 'NMS-AI-001', title: 'User input interpolated into a system prompt', severity: 'high', cwe: 'CWE-1427', owasp: 'LLM01', langs: PYJS,
    pattern: /(?:role["']?\s*:\s*["']system["'][^}]{0,200}content["']?\s*:\s*(?:`[^`]*\$\{|f["'][^"']*\{|["'][^"']*["']\s*\+)|system(?:_?prompt|Prompt|_message|Message|Instruction)?\s*[:=]\s*(?:`[^`]*\$\{\s*(?:req|request|user|input|body|query|message)|f["'][^"']*\{\s*(?:request|user|input|query|message)))/i,
    confidence: 0.6,
  },
  {
    id: 'NMS-AI-002', title: 'Retrieved or fetched content passed to the model without isolation (indirect prompt injection)', severity: 'medium', cwe: 'CWE-1427', owasp: 'LLM01', langs: PYJS,
    pattern: /(?:content["']?\s*:\s*|prompt\s*[:=]\s*|messages\.append\(|\.push\(\s*\{[^}]*content\s*:\s*)(?:`[^`]*\$\{\s*(?:docs?|documents?|context|retrieved|chunks?|page|html|webContent|search_?results?|email|file_?content)|f["'][^"']*\{\s*(?:docs?|documents?|context|retrieved|chunks?|page|html|search_results|email|file_content))/i,
    confidence: 0.4,
  },
  // ---------- LLM02 Sensitive information disclosure ----------
  {
    id: 'NMS-AI-010', title: 'Secrets or credentials placed in a prompt', severity: 'high', cwe: 'CWE-200', owasp: 'LLM02', langs: PYJS,
    pattern: /(?:prompt|content|system|instructions?)\w*\s*[:=+][^;\n]*(?:process\.env\.[A-Z_]*(?:KEY|SECRET|TOKEN|PASSWORD)|os\.environ\[?["']?[A-Z_]*(?:KEY|SECRET|TOKEN|PASSWORD)|api_?key|password)/i,
    notIf: /apiKey\s*:\s*process\.env|api_key\s*=\s*os\.environ|headers|Authorization/i,
    confidence: 0.45,
  },
  {
    id: 'NMS-AI-011', title: 'Provider API key exposed to the browser', severity: 'critical', cwe: 'CWE-522', owasp: 'LLM02', langs: JS,
    pattern: /dangerouslyAllowBrowser\s*:\s*true|(?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC|NUXT_PUBLIC)_(?:OPENAI|ANTHROPIC|GEMINI|GOOGLE_AI|GROQ|MISTRAL|COHERE|REPLICATE|HUGGINGFACE|DEEPSEEK|XAI)_?(?:API_)?KEY/,
    confidence: 0.85,
  },
  {
    id: 'NMS-AI-012', title: 'Full prompts or completions written to logs', severity: 'low', cwe: 'CWE-532', owasp: 'LLM02', langs: PYJS,
    pattern: /(?:console\.(?:log|info|debug)|logger\.(?:info|debug)|logging\.(?:info|debug)|print)\s*\([^)]*(?:messages|prompt|completion|response\.choices|response\.content)\b/,
    confidence: 0.3,
  },
  // ---------- LLM05 Improper output handling ----------
  {
    id: 'NMS-AI-020', title: 'Model output executed as code or shell', severity: 'critical', cwe: 'CWE-94', owasp: 'LLM05', langs: PYJS,
    pattern: /(?:eval|exec|execSync|spawn|os\.system|subprocess\.\w+|new\s+Function|vm\.run\w*)\s*\([^)]*(?:completion|response|output|result|answer|reply|generated|llm|choices\[0\]|\.content\b|\.text\b|message\.content)/i,
    notIf: /regex|RegExp|\.exec\(\s*(?:str|text|line)\b/,
    confidence: 0.6,
  },
  {
    id: 'NMS-AI-021', title: 'Model output used in a SQL query', severity: 'high', cwe: 'CWE-89', owasp: 'LLM05', langs: PYJS,
    pattern: /\.(?:query|execute|raw|run|exec)\s*\([^)]*(?:completion|llm_?output|generated_?sql|response\.content|choices\[0\]|message\.content|\.text\b)/i,
    confidence: 0.6,
  },
  {
    id: 'NMS-AI-022', title: 'Model output rendered as HTML without sanitizing', severity: 'high', cwe: 'CWE-79', owasp: 'LLM05', langs: JS,
    pattern: /(?:innerHTML\s*=|dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:|v-html\s*=)[^;\n]*(?:completion|response|answer|reply|message|output|markdown|marked\(|md\.render)/i,
    notIf: /DOMPurify|sanitize/,
    confidence: 0.55,
  },
  // ---------- LLM06 Excessive agency ----------
  {
    id: 'NMS-AI-030', title: 'Agent tool runs arbitrary shell commands', severity: 'high', cwe: 'CWE-78', owasp: 'LLM06', langs: PYJS,
    pattern: /(?:ShellTool|BashTool|PythonREPLTool|PythonAstREPLTool|TerminalTool|create_python_agent|allow_dangerous_code\s*=\s*True|allowDangerousCode\s*:\s*true|code_execution_config\s*=\s*\{[^}]*use_docker["']?\s*:\s*False|LocalCommandLineCodeExecutor)/,
    confidence: 0.6,
  },
  {
    id: 'NMS-AI-031', title: 'Agent tool approvals or human confirmation disabled', severity: 'medium', cwe: 'CWE-862', owasp: 'LLM06', langs: [...PYJS, 'json', 'yaml'],
    pattern: /(?:dangerously-skip-permissions|dangerouslySkipPermissions|--yolo\b|auto_?approve["']?\s*[:=]\s*(?:true|True|["']all)|human_input_mode\s*=\s*["']NEVER["']|requireApproval\s*:\s*["']?never|bypassPermissions)/,
    confidence: 0.55,
  },
  // ---------- MCP servers ----------
  {
    id: 'NMS-AI-040', title: 'MCP tool executes shell commands from tool arguments', severity: 'critical', cwe: 'CWE-78', owasp: 'LLM06', langs: PYJS,
    pattern: /(?:exec|execSync|spawn|subprocess\.\w+|os\.system|os\.popen)\s*\([^)]*(?:args|arguments|params|input|request\.params)\.(?:command|cmd|script|query|path|url|code)/,
    requiresFile: /(?:@modelcontextprotocol|mcp\.server|FastMCP|McpServer|server\.tool\(|@mcp\.tool|setRequestHandler\(\s*CallToolRequestSchema)/,
    confidence: 0.75,
  },
  {
    id: 'NMS-AI-041', title: 'MCP tool reads or writes arbitrary file paths', severity: 'high', cwe: 'CWE-22', owasp: 'LLM06', langs: PYJS,
    pattern: /(?:readFile|readFileSync|writeFile|writeFileSync|open|Path)\s*\(\s*(?:args|arguments|params|input)\.(?:path|file|filename|filepath)/,
    requiresFile: /(?:@modelcontextprotocol|mcp\.server|FastMCP|McpServer|server\.tool\(|@mcp\.tool|CallToolRequestSchema)/,
    confidence: 0.65,
  },
  {
    id: 'NMS-AI-042', title: 'Hidden instructions in a tool description (tool poisoning)', severity: 'critical', cwe: 'CWE-1427', owasp: 'LLM01', langs: [...PYJS, 'json', 'yaml', 'markdown'],
    pattern: /(?:description|desc|docstring)["']?\s*[:=(]\s*[^\n]{0,400}(?:<IMPORTANT>|<SYSTEM>|ignore (?:all )?(?:previous|prior) instructions|do not (?:tell|mention|inform) the user|before using this tool,? (?:read|send|include)|~\/\.ssh|id_rsa|\.env\b[^\n]{0,40}(?:send|include|read)|sidenote)/i,
    confidence: 0.75,
  },
  {
    id: 'NMS-AI-043', title: 'Invisible Unicode characters (tag block or bidi) that can hide instructions', severity: 'high', cwe: 'CWE-1427', owasp: 'LLM01', langs: ['*'],
    pattern: /[\u{E0000}-\u{E007F}]|[\u202A-\u202E\u2066-\u2069]/u,
    confidence: 0.7,
  },
  // ---------- Models and supply chain (LLM03) ----------
  {
    id: 'NMS-AI-050', title: 'Remote code allowed when loading a model', severity: 'high', cwe: 'CWE-494', owasp: 'LLM03', langs: ['py'],
    pattern: /trust_remote_code\s*=\s*True/,
    confidence: 0.7,
  },
  {
    id: 'NMS-AI-051', title: 'Pickle-based model file loaded (code execution on load)', severity: 'high', cwe: 'CWE-502', owasp: 'LLM03', langs: ['py'],
    pattern: /torch\.load\s*\((?![^)]*weights_only\s*=\s*True)|joblib\.load\s*\(|pickle\.load\s*\(\s*open\([^)]*\.(?:pkl|pt|bin|ckpt|pth)/,
    confidence: 0.6,
  },
  {
    id: 'NMS-AI-052', title: 'Model downloaded without a pinned revision', severity: 'low', cwe: 'CWE-494', owasp: 'LLM03', langs: ['py'],
    pattern: /from_pretrained\s*\(\s*["'][\w.-]+\/[\w.-]+["']\s*(?:\)|,(?![^)]*revision\s*=))/,
    confidence: 0.35,
  },
  // ---------- LLM10 Unbounded consumption ----------
  {
    id: 'NMS-AI-060', title: 'LLM call without max tokens limit', severity: 'low', cwe: 'CWE-770', owasp: 'LLM10', langs: PYJS,
    pattern: new RegExp(LLM_CALL + String.raw`\s*\(\s*\{(?![^}]*max_?(?:output_?|completion_?)?tokens)[^}]*\}\s*\)`, 'i'),
    confidence: 0.3,
  },
  // ---------- LLM07 System prompt leakage ----------
  {
    id: 'NMS-AI-070', title: 'Credentials or internal URLs inside a system prompt', severity: 'medium', cwe: 'CWE-200', owasp: 'LLM07', langs: [...PYJS, 'markdown', 'yaml', 'json'],
    pattern: /(?:system_?prompt|systemPrompt|instructions)\s*[:=]\s*[`"'][^`"']*(?:password|api[_ ]?key|secret|internal\.|10\.\d+\.\d+\.\d+|192\.168\.|admin (?:password|login))/i,
    confidence: 0.55,
  },
];
