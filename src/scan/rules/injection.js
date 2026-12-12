// Injection sinks: SQL, OS command, code evaluation, path traversal, template and LDAP/XPath/NoSQL.
// Patterns are deliberately broad; the model verifier decides what is real.
const JS = ['js', 'ts'];
const USER = String.raw`(?:req|request|ctx|event|params|query|body|args|input|user|form|payload|data)\b`;

export default [
  // ---------- SQL injection ----------
  {
    id: 'NMS-INJ-001', title: 'SQL query built with string concatenation or interpolation', severity: 'high', cwe: 'CWE-89', owasp: 'A03', langs: [...JS],
    pattern: new RegExp(String.raw`\.(?:query|execute|exec|raw|run|all|get|prepare|\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\s*\(\s*(?:` + '`' + String.raw`[^` + '`' + String.raw`]*\$\{|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM)[^"']*["']\s*\+)`, 'i'),
    confidence: 0.6,
  },
  {
    id: 'NMS-INJ-002', title: 'SQL query built with string formatting', severity: 'high', cwe: 'CWE-89', owasp: 'A03', langs: ['py'],
    pattern: /\.(?:execute|executemany|raw|extra|text)\s*\(\s*(?:f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^"']*["']\s*(?:%|\+|\.format\())/i,
    confidence: 0.65,
  },
  {
    id: 'NMS-INJ-003', title: 'SQL query with user input concatenated', severity: 'high', cwe: 'CWE-89', owasp: 'A03', langs: ['php'],
    pattern: /(?:mysqli?_query|->query|->exec|->prepare|pg_query)\s*\([^;]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|"\s*\.\s*\$|\{\$)/i,
    confidence: 0.7,
  },
  {
    id: 'NMS-INJ-004', title: 'SQL built with string concatenation', severity: 'high', cwe: 'CWE-89', owasp: 'A03', langs: ['java', 'kotlin', 'cs', 'go'],
    pattern: /(?:createStatement\(\)\.execute\w*|executeQuery|executeUpdate|\.Query(?:Row|Context)?|\.Exec(?:Context)?|SqlCommand|createQuery|createNativeQuery)\s*\(\s*(?:"[^"]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^"]*"\s*\+|fmt\.Sprintf|String\.format|\$")/i,
    confidence: 0.65,
  },
  {
    id: 'NMS-INJ-005', title: 'Ruby SQL with interpolation', severity: 'high', cwe: 'CWE-89', owasp: 'A03', langs: ['rb'],
    pattern: /\.(?:where|find_by_sql|execute|order|group|having|joins|select)\s*\(\s*"[^"]*#\{/,
    confidence: 0.65,
  },
  // ---------- NoSQL ----------
  {
    id: 'NMS-INJ-006', title: 'NoSQL query takes a request object directly', severity: 'high', cwe: 'CWE-943', owasp: 'A03', langs: JS,
    pattern: /\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|aggregate|countDocuments)\s*\(\s*(?:req|request)\.(?:body|query|params)\s*[,)]/,
    confidence: 0.7,
  },
  {
    id: 'NMS-INJ-007', title: 'MongoDB $where with dynamic code', severity: 'high', cwe: 'CWE-943', owasp: 'A03', langs: [...JS, 'py'],
    pattern: /["']?\$where["']?\s*:\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+|[a-zA-Z_])/,
    confidence: 0.6,
  },
  // ---------- OS command injection ----------
  {
    id: 'NMS-INJ-010', title: 'Shell command built from dynamic input', severity: 'critical', cwe: 'CWE-78', owasp: 'A03', langs: JS,
    pattern: new RegExp(String.raw`\b(?:exec|execSync|spawnSync|spawn)\s*\(\s*(?:` + '`' + String.raw`[^` + '`' + String.raw`]*\$\{|["'][^"']*["']\s*\+|` + USER + ')'),
    notIf: /execFile|\.exec\(\s*\)|regex|RegExp|\/\w+\/[gimsuy]*\.exec/,
    confidence: 0.65,
  },
  {
    id: 'NMS-INJ-011', title: 'spawn or execFile with shell: true', severity: 'high', cwe: 'CWE-78', owasp: 'A03', langs: JS,
    pattern: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*shell\s*:\s*true/,
    confidence: 0.55,
  },
  {
    id: 'NMS-INJ-012', title: 'Python shell command with dynamic input', severity: 'critical', cwe: 'CWE-78', owasp: 'A03', langs: ['py'],
    pattern: /(?:os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output|check_call|getoutput|getstatusoutput)|commands\.getoutput)\s*\((?:[^)]*shell\s*=\s*True|\s*f["']|\s*["'][^"']*["']\s*(?:%|\+|\.format)|\s*[a-zA-Z_][\w.]*\s*[,)])/,
    notIf: /shell\s*=\s*False|\[\s*["']/,
    confidence: 0.6,
  },
  {
    id: 'NMS-INJ-013', title: 'PHP command execution with variable input', severity: 'critical', cwe: 'CWE-78', owasp: 'A03', langs: ['php'],
    pattern: /\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\([^)]*\$/,
    notIf: /escapeshellarg\(/,
    confidence: 0.7,
  },
  {
    id: 'NMS-INJ-014', title: 'Command execution with concatenated input', severity: 'critical', cwe: 'CWE-78', owasp: 'A03', langs: ['java', 'kotlin', 'go', 'rb', 'cs'],
    pattern: /(?:Runtime\.getRuntime\(\)\.exec|new ProcessBuilder|exec\.Command|Process\.Start|`[^`]*#\{|%x\(|system\(|IO\.popen)\s*\(?\s*(?:"[^"]*"\s*\+|[a-z]\w*\s*\+|fmt\.Sprintf|"sh",\s*"-c"|"bash",\s*"-c"|"cmd",\s*"\/c")/i,
    confidence: 0.6,
  },
  // ---------- Code evaluation ----------
  {
    id: 'NMS-INJ-020', title: 'eval or Function constructor on dynamic input', severity: 'critical', cwe: 'CWE-95', owasp: 'A03', langs: JS,
    pattern: /(?:^|[^.\w])(?:eval|new\s+Function|setTimeout|setInterval)\s*\(\s*(?!["'`]\s*[,)]|function|\(|async|\w+\s*=>)(?:[a-zA-Z_$][\w$.[\]'"]*|`[^`]*\$\{)/,
    notIf: /setTimeout\s*\(\s*[a-zA-Z_$][\w$.]*\s*,|setInterval\s*\(\s*[a-zA-Z_$][\w$.]*\s*,/,
    confidence: 0.55,
  },
  {
    id: 'NMS-INJ-021', title: 'vm module runs dynamic code', severity: 'high', cwe: 'CWE-95', owasp: 'A03', langs: JS,
    pattern: /\bvm\d?\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|new\s+vm\.Script\s*\(/,
    confidence: 0.5,
  },
  {
    id: 'NMS-INJ-022', title: 'Python eval/exec on dynamic input', severity: 'critical', cwe: 'CWE-95', owasp: 'A03', langs: ['py'],
    pattern: /(?:^|[^.\w])(?:eval|exec|compile)\s*\(\s*(?!["'][^"']*["']\s*\))/,
    notIf: /ast\.literal_eval|\.eval\(\)|model\.eval|# nosec/,
    confidence: 0.55,
  },
  {
    id: 'NMS-INJ-023', title: 'PHP eval, assert or preg_replace /e', severity: 'critical', cwe: 'CWE-95', owasp: 'A03', langs: ['php'],
    pattern: /\b(?:eval|assert|create_function)\s*\(\s*\$|preg_replace\s*\(\s*["'][^"']*\/e[a-z]*["']/,
    confidence: 0.75,
  },
  {
    id: 'NMS-INJ-024', title: 'Ruby eval/send/constantize on input', severity: 'high', cwe: 'CWE-95', owasp: 'A03', langs: ['rb'],
    pattern: /\b(?:eval|instance_eval|class_eval|send|public_send|constantize)\s*\(?\s*params\[/,
    confidence: 0.75,
  },
  // ---------- Path traversal ----------
  {
    id: 'NMS-INJ-030', title: 'File path built from request input', severity: 'high', cwe: 'CWE-22', owasp: 'A01', langs: JS,
    pattern: /(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|unlink|unlinkSync|rm|rmSync|sendFile|download|res\.sendFile|path\.join|path\.resolve)\s*\([^)]*(?:req|request|ctx)\.(?:query|params|body|path|url)/,
    confidence: 0.65,
  },
  {
    id: 'NMS-INJ-031', title: 'File opened with request input', severity: 'high', cwe: 'CWE-22', owasp: 'A01', langs: ['py'],
    pattern: /(?:open|send_file|send_from_directory|FileResponse|os\.path\.join|Path)\s*\([^)]*(?:request\.(?:args|form|GET|POST|values|json|files)|params\[|kwargs\[)/,
    confidence: 0.65,
  },
  {
    id: 'NMS-INJ-032', title: 'PHP file include or read with user input', severity: 'critical', cwe: 'CWE-98', owasp: 'A01', langs: ['php'],
    pattern: /\b(?:include|include_once|require|require_once|file_get_contents|fopen|readfile|file|unlink)\s*\(?\s*[^;]*\$_(?:GET|POST|REQUEST|COOKIE)/,
    confidence: 0.8,
  },
  {
    id: 'NMS-INJ-033', title: 'Archive extraction without path checks (zip slip)', severity: 'high', cwe: 'CWE-22', owasp: 'A01', langs: ['py', 'java', 'go', ...JS],
    pattern: /\.extractall\s*\((?![^)]*filter\s*=)|ZipEntry.*getName\(\)|zip\.OpenReader|\.entries\(\).*\.path|tarfile\.open/,
    confidence: 0.4,
  },
  // ---------- Template / SSTI ----------
  {
    id: 'NMS-INJ-040', title: 'Server-side template rendered from user string', severity: 'critical', cwe: 'CWE-1336', owasp: 'A03', langs: ['py'],
    pattern: /render_template_string\s*\(|Template\s*\(\s*(?:request|f["']|[a-z_]+\s*\+)|jinja2\.Template\s*\(\s*[a-z_]/,
    confidence: 0.6,
  },
  {
    id: 'NMS-INJ-041', title: 'Template compiled from dynamic input', severity: 'high', cwe: 'CWE-1336', owasp: 'A03', langs: JS,
    pattern: /(?:ejs\.render|pug\.render|pug\.compile|handlebars\.compile|Handlebars\.compile|nunjucks\.renderString|_\.template|lodash\.template|doT\.template)\s*\(\s*(?:req|request|`[^`]*\$\{|[a-zA-Z_$][\w$.]*\s*[+,)])/,
    confidence: 0.5,
  },
  // ---------- LDAP / XPath / header ----------
  {
    id: 'NMS-INJ-050', title: 'LDAP filter built from input', severity: 'high', cwe: 'CWE-90', owasp: 'A03', langs: ['*'],
    pattern: /(?:search|search_s|ldap_search)\s*\([^)]*\((?:uid|cn|mail|sAMAccountName)=["']?\s*(?:\+|\$\{|%s|\{|#\{|"\s*\.)/i,
    confidence: 0.6,
  },
  {
    id: 'NMS-INJ-051', title: 'XPath query built from input', severity: 'high', cwe: 'CWE-643', owasp: 'A03', langs: ['*'],
    pattern: /(?:xpath|evaluate|selectNodes|selectSingleNode)\s*\(\s*(?:["'][^"']*\[@?\w+\s*=\s*['"]?\s*["']\s*\+|`[^`]*\$\{|f["'])/i,
    confidence: 0.55,
  },
  {
    id: 'NMS-INJ-052', title: 'Response header set from request input (CRLF / header injection)', severity: 'medium', cwe: 'CWE-113', owasp: 'A03', langs: [...JS, 'py', 'php'],
    pattern: /(?:setHeader|res\.set|res\.header|header|response\.headers\[)\s*\(?[^)]*(?:req|request)\.(?:query|params|body|args|GET)|header\s*\(\s*["'][^"']*:\s*["']\s*\.\s*\$_(?:GET|POST)/,
    confidence: 0.5,
  },
  // ---------- Log injection ----------
  {
    id: 'NMS-INJ-060', title: 'Log4j-style lookup pattern in logged input', severity: 'medium', cwe: 'CWE-117', owasp: 'A09', langs: ['java', 'kotlin'],
    pattern: /log(?:ger)?\.(?:info|warn|error|debug|trace)\s*\([^)]*(?:getParameter|getHeader|request\.)/,
    confidence: 0.4,
  },
];
