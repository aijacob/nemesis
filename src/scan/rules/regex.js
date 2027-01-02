// Regular expressions that a short text can keep busy. They are measured, not matched: see src/regex/.
const LANGS = ['js', 'ts', 'py', 'java', 'kotlin', 'php', 'rb', 'cs'];
const rule = (id, title, severity, confidence, why, fix) => ({ id, title, severity, confidence, cwe: 'CWE-1333', owasp: 'A05', langs: LANGS, measured: true, why, fix });

export const REGEX_RULES = {
  exponential: rule('NMS-DOS-001', 'Regular expression that a short text can hang', 'high', 0.85,
    'Each extra piece of text multiplies the work, so a few dozen characters keep the program busy for minutes or for good. In Node.js nothing else runs in that time.',
    'Make sure only one part of the pattern can match a given character, step through the text with indexOf or startsWith, or use an engine without backtracking (RE2).'),
  steep: rule('NMS-DOS-002', 'Regular expression that gets very slow on long text', 'medium', 0.7,
    'Work grows with the cube of the length or worse, so some tens of kilobytes are enough to stop the program for minutes.',
    'Cut the text to a sensible length first, give the repeats a limit, or split the check into simple steps.'),
  slow: rule('NMS-DOS-003', 'Regular expression that slows down on very long text', 'low', 0.4,
    'Work grows with the square of the length. It matters when text from outside can be hundreds of kilobytes long, such as an address, a feed or an upload.',
    'Limit the length of the text before matching. Trimming and splitting can be done without a pattern.'),
};
export default Object.values(REGEX_RULES);
