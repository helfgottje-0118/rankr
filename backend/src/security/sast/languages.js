// Language model for the native RANKR analyzer: file extensions, user-controlled
// sources, sanitizers per vulnerability class, assignment syntax and function
// boundaries. Used by native.js to run lightweight intraprocedural taint tracking.

export const EXTENSIONS = {
  ".py": "python",
  ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
  ".ts": "typescript", ".tsx": "typescript",
  ".php": "php", ".phtml": "php", ".inc": "php",
  ".go": "go",
  ".java": "java", ".kt": "java",
  ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
  ".rb": "ruby", ".erb": "ruby",
  ".rs": "rust",
};

export const ALL_CATS = ["sqli", "xss", "cmdi", "path-traversal", "ssrf", "deserialization", "code-injection", "open-redirect", "xxe", "ldap", "header-injection", "file-upload"];

const NUMERIC = ["numeric"]; // marker: casting to number neutralises every string-injection class

export const LANGS = {
  php: {
    sources: [/\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER\s*\[\s*['"](HTTP_|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO))/, /php:\/\/input/, /->get_(param|params|json_params|body_params|query_params|body)\s*\(/, /\$request\s*\[/, /getallheaders\s*\(/, /filter_input\s*\(\s*INPUT_(GET|POST|COOKIE|REQUEST|SERVER)\s*,\s*['"][^'"]+['"]\s*\)/],
    var: /\$[A-Za-z_]\w*/g,
    assign: /^\s*(\$[A-Za-z_]\w*)(?:\s*\[[^\]]*\])*\s*(\.=|=)(?!=)\s*(.+)$/,
    funcStart: /^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?\w+\s*\(/,
    lineComment: /(^|[^:"'\\])(\/\/|#(?!\[)).*$/,
    sanitizers: {
      numeric: /\b(intval|absint|floatval|boolval)\s*\(|\(\s*(int|integer|float|bool)\s*\)|\bctype_digit\s*\(|\bis_numeric\s*\(/,
      sqli: /->prepare\s*\(|\besc_sql\s*\(|\bmysqli_real_escape_string\s*\(|\b(mysql_real_escape_string|pg_escape_string|pg_escape_literal|sqlite_escape_string)\s*\(|->quote\s*\(|->real_escape_string\s*\(|\bsanitize_key\s*\(|\bwpdb::prepare/,
      xss: /\b(esc_html|esc_attr|esc_url|esc_js|esc_textarea|esc_xml|esc_html__|esc_attr__|esc_html_e|esc_attr_e|wp_kses|wp_kses_post|wp_kses_data|htmlspecialchars|htmlentities|strip_tags|sanitize_text_field|sanitize_email|sanitize_key|sanitize_title|sanitize_file_name|json_encode|wp_json_encode|urlencode|rawurlencode|number_format)\s*\(/,
      cmdi: /\b(escapeshellarg|escapeshellcmd)\s*\(/,
      "path-traversal": /\b(basename|sanitize_file_name|realpath|validate_file|wp_basename)\s*\(/,
      ssrf: /\b(wp_safe_remote_(get|post|request|head)|wp_http_validate_url)\s*\(/,
      "open-redirect": /\bwp_safe_redirect\s*\(|\bwp_validate_redirect\s*\(/,
      "code-injection": /$^/,
      deserialization: /$^/,
    },
  },
  python: {
    sources: [/\brequest\.(args|form|values|json|data|files|cookies|headers|get_json|get_data|GET|POST|body|query_params|path_params|match_info)\b/, /\binput\s*\(/, /\bsys\.argv\b/, /\bos\.environ\b/, /\bself\.request\.(GET|POST|body|arguments)/, /\bget_argument\s*\(/],
    var: /\b[A-Za-z_]\w*\b/g,
    assign: /^\s*([A-Za-z_]\w*)\s*(?::\s*[\w\[\], .]+)?\s*(\+=|=)(?!=)\s*(.+)$/,
    funcStart: /^\s*(async\s+)?def\s+\w+\s*\(/,
    lineComment: /(^|[^"'\\])#.*$/,
    sanitizers: {
      numeric: /\b(int|float|bool)\s*\(|\.isdigit\s*\(\s*\)|\buuid\.UUID\s*\(/,
      sqli: /\bescape_string\s*\(|\bsqlalchemy\.text\s*\([^)]*\)\.bindparams|\bquote_ident\s*\(/,
      xss: /\b(escape|html\.escape|markupsafe\.escape|bleach\.clean|cgi\.escape|quote|urllib\.parse\.quote)\s*\(/,
      cmdi: /\b(shlex\.quote|pipes\.quote)\s*\(/,
      "path-traversal": /\b(secure_filename|os\.path\.basename|safe_join|werkzeug\.utils\.secure_filename)\s*\(/,
      ssrf: /\b(validate_url|is_safe_url|url_has_allowed_host_and_scheme)\s*\(/,
      "open-redirect": /\b(url_has_allowed_host_and_scheme|is_safe_url)\s*\(/,
      "code-injection": /\bast\.literal_eval\s*\(/,
      deserialization: /$^/,
    },
  },
  javascript: {
    sources: [/\breq(uest)?\.(query|body|params|headers|cookies|files|file|url|originalUrl|path)\b/, /\bctx\.(query|request\.body|params|request\.query)\b/, /\b(location\.(search|hash|href)|document\.(URL|location|referrer|cookie)|window\.name)\b/, /\bprocess\.argv\b/, /\bevent\.(data|body|queryStringParameters|pathParameters)\b/, /\bURLSearchParams\s*\(\s*(location|window\.location)/, /\.searchParams\.get\s*\(/],
    var: /\b[A-Za-z_$][\w$]*\b/g,
    assign: /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?\s*(\+=|=)(?![=>])\s*(.+)$/,
    destructure: /^\s*(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(.+)$/,
    funcStart: /^\s*(?:export\s+)?(?:async\s+)?function\b|^\s*(?:public|private|protected|static|async|\s)*\w+\s*\([^)]*\)\s*(?::\s*[\w<>\[\]|, ]+)?\s*\{\s*$/,
    lineComment: /(^|[^:"'`\\])\/\/.*$/,
    sanitizers: {
      numeric: /\b(parseInt|parseFloat|Number|Math\.(floor|round|trunc))\s*\(|\bisNaN\s*\(|^\s*\+\w/,
      sqli: /\b(escape|mysql\.escape|pg\.escapeLiteral|sqlstring\.escape|escapeId|format)\s*\(/,
      xss: /\b(escapeHtml|escape|encodeURIComponent|DOMPurify\.sanitize|sanitizeHtml|xss|he\.encode|validator\.escape|textContent)\b/,
      cmdi: /\b(shellescape|shell-quote|quote)\s*\(/,
      "path-traversal": /\bpath\.basename\s*\(|\bsanitize-filename\b|\bsanitizeFilename\s*\(/,
      ssrf: /\b(isAllowedUrl|validateUrl|ssrfFilter|isSafeUrl)\s*\(/,
      "open-redirect": /\b(isSafeRedirect|isAllowedRedirect)\s*\(/,
      "code-injection": /$^/,
      deserialization: /$^/,
    },
  },
  go: {
    sources: [/\br\.(URL\.Query\(\)|FormValue|PostFormValue|Form\b|PostForm\b|Header\.Get|Body\b|URL\.Path|URL\.RawQuery|Cookie\s*\()/, /\bc\.(Query|Param|PostForm|FormValue|GetHeader|DefaultQuery|ShouldBind\w*|BindJSON|Bind)\s*\(/, /\bmux\.Vars\s*\(/, /\bos\.Args\b/, /\bos\.Getenv\s*\(/, /\bchi\.URLParam\s*\(/],
    var: /\b[A-Za-z_]\w*\b/g,
    assign: /^\s*(?:var\s+)?([A-Za-z_]\w*)(?:\s*,\s*[A-Za-z_]\w*)*\s*(?:[\w.\[\]*]+\s*)?(:=|=|\+=)(?!=)\s*(.+)$/,
    funcStart: /^\s*func\b/,
    lineComment: /(^|[^:"'`\\])\/\/.*$/,
    sanitizers: {
      numeric: /\bstrconv\.(Atoi|ParseInt|ParseFloat|ParseBool|ParseUint)\s*\(/,
      sqli: /$^/,
      xss: /\b(html\.EscapeString|template\.HTMLEscapeString|url\.QueryEscape|template\.JSEscapeString)\s*\(/,
      cmdi: /$^/,
      "path-traversal": /\b(filepath\.Base|path\.Base)\s*\(|\bfilepath\.Clean\s*\(\s*"\/"\s*\+/,
      ssrf: /$^/,
      "open-redirect": /$^/,
      "code-injection": /$^/,
      deserialization: /$^/,
    },
  },
  java: {
    sources: [/\brequest\.(getParameter|getParameterValues|getParameterMap|getHeader|getHeaders|getCookies|getQueryString|getInputStream|getReader|getRequestURI|getPathInfo)\s*\(/, /@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b/, /\bSystem\.getenv\s*\(/, /\bargs\s*\[/],
    var: /\b[A-Za-z_]\w*\b/g,
    assign: /^\s*(?:final\s+)?(?:[\w<>\[\],.? ]+\s+)?([A-Za-z_]\w*)\s*(\+=|=)(?!=)\s*(.+)$/,
    funcStart: /^\s*(public|private|protected|static|\s)+[\w<>\[\],.? ]+\s+\w+\s*\([^;]*$/,
    lineComment: /(^|[^:"'\\])\/\/.*$/,
    sanitizers: {
      numeric: /\b(Integer\.parseInt|Long\.parseLong|Integer\.valueOf|Long\.valueOf|Double\.parseDouble|UUID\.fromString)\s*\(/,
      sqli: /\bESAPI\.encoder\(\)\.encodeForSQL\s*\(/,
      xss: /\b(StringEscapeUtils\.escapeHtml4?|HtmlUtils\.htmlEscape|Encode\.forHtml\w*|ESAPI\.encoder\(\)\.encodeForHTML\w*|escapeHtml)\s*\(/,
      cmdi: /$^/,
      "path-traversal": /\b(FilenameUtils\.getName|Paths\.get\([^)]*\)\.getFileName)\s*\(|\.getFileName\s*\(\s*\)/,
      ssrf: /$^/,
      "open-redirect": /$^/,
      "code-injection": /$^/,
      deserialization: /$^/,
    },
  },
  ruby: {
    sources: [/\bparams\s*\[/, /\bparams\.(require|permit|fetch|to_unsafe_h)/, /\brequest\.(params|body|headers|cookies|query_string|path|url|referer|env)\b/, /\bcookies\s*\[/, /\bARGV\b/, /\bENV\s*\[/, /\bgets\b/],
    var: /@?\b[a-z_]\w*\b/g,
    assign: /^\s*(@?[a-z_]\w*)\s*(\+=|=|\|\|=)(?![=~])\s*(.+)$/,
    funcStart: /^\s*def\s+/,
    lineComment: /(^|[^"'\\])#(?!\{).*$/,
    sanitizers: {
      numeric: /\.(to_i|to_f)\b|\bInteger\s*\(|\bFloat\s*\(/,
      sqli: /\b(sanitize_sql\w*|quote|connection\.quote)\s*\(/,
      xss: /\b(h|html_escape|ERB::Util\.html_escape|CGI\.escapeHTML|sanitize|strip_tags)\s*[\(\s]/,
      cmdi: /\bShellwords\.(escape|shellescape)\b|\.shellescape\b/,
      "path-traversal": /\bFile\.basename\s*\(/,
      ssrf: /$^/,
      "open-redirect": /$^/,
      "code-injection": /$^/,
      deserialization: /$^/,
    },
  },
  c: {
    sources: [/\bargv\s*\[/, /\bgetenv\s*\(/, /\b(fgets|gets|scanf|fscanf|sscanf|recv|recvfrom|read|getline)\s*\(/],
    var: /\b[A-Za-z_]\w*\b/g,
    assign: /^\s*(?:(?:const|unsigned|signed|static|struct|char|int|long|short|size_t|void|auto|std::string|string|[\w:<>]+)\s*[\*&\s]*)*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(\+=|=)(?!=)\s*(.+)$/,
    // functions that write attacker data into their first/2nd argument buffer
    outParam: /\b(?:fgets|gets|read|recv|recvfrom|getline)\s*\(\s*&?([A-Za-z_]\w*)|\b(?:scanf)\s*\(\s*"[^"]*"\s*,\s*&?([A-Za-z_]\w*)|\b(?:fscanf|sscanf)\s*\([^,]+,\s*"[^"]*"\s*,\s*&?([A-Za-z_]\w*)|\bread\s*\(\s*\w+\s*,\s*&?([A-Za-z_]\w*)/,
    propagate: /\b(?:strcpy|strncpy|strcat|strncat|sprintf|snprintf|memcpy|stpcpy)\s*\(\s*([A-Za-z_]\w*)/,
    funcStart: /^[A-Za-z_][\w\s\*:<>,]*\b\w+\s*\([^;]*\)\s*(const\s*)?\{?\s*$/,
    lineComment: /(^|[^:"'\\])\/\/.*$/,
    sanitizers: {
      numeric: /\b(atoi|atol|strtol|strtoul|strtoll|strtod)\s*\(/,
      sqli: /\bsqlite3_(bind_\w+|mprintf\s*\(\s*"[^"]*%q)|\bmysql_real_escape_string\s*\(/,
      xss: /$^/,
      cmdi: /$^/,
      "path-traversal": /\b(basename|realpath)\s*\(/,
      ssrf: /$^/,
      "open-redirect": /$^/,
      "code-injection": /$^/,
      deserialization: /$^/,
    },
  },
  rust: {
    sources: [/\bstd::env::args\b|\benv::args\s*\(/, /\b(web::)?(Query|Form|Path|Json)\s*</, /\.query_string\s*\(\s*\)/, /\bstdin\s*\(\s*\)/, /\benv::var\s*\(/, /\breq\.(uri|headers|match_info)\s*\(/],
    var: /\b[a-z_]\w*\b/g,
    assign: /^\s*let\s+(?:mut\s+)?([a-z_]\w*)\s*(?::[^=]+)?(=)(?!=)\s*(.+)$/,
    funcStart: /^\s*(pub\s+)?(async\s+)?fn\s+/,
    lineComment: /(^|[^:"'\\])\/\/.*$/,
    sanitizers: {
      numeric: /\.parse::<\s*(u|i|f)\d+\s*>\s*\(|\bparse::<\s*(usize|isize)\s*>/,
      sqli: /$^/,
      xss: /\b(html_escape|encode_text|encode_safe|ammonia::clean)\s*\(/,
      cmdi: /$^/,
      "path-traversal": /\.file_name\s*\(\s*\)/,
      ssrf: /$^/,
      "open-redirect": /$^/,
      "code-injection": /$^/,
      deserialization: /$^/,
    },
  },
};
LANGS.typescript = LANGS.javascript;
LANGS.cpp = LANGS.c;

export function languageOf(file) {
  const m = String(file).toLowerCase().match(/\.[a-z0-9]+$/);
  return m ? EXTENSIONS[m[0]] || null : null;
}

export { NUMERIC };
