const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { readJsonBody, sendJson } = require('../lib/auth');
const { requireAuth } = require('../lib/guard');

const MAX_CODE_LEN = 50000;
const MAX_STDIN_LEN = 10000;

function findLocalJdkBin() {
  if (process.env.VERCEL) return null;
  const candidates = [];
  if (process.env.JAVA_HOME) candidates.push(path.join(process.env.JAVA_HOME, 'bin'));
  if (process.platform === 'win32') {
    const javaRoot = 'C:\\Program Files\\Java';
    try {
      if (fs.existsSync(javaRoot)) {
        const dirs = fs.readdirSync(javaRoot)
          .filter((d) => /^jdk/i.test(d))
          .sort()
          .reverse();
        for (const d of dirs) candidates.push(path.join(javaRoot, d, 'bin'));
      }
    } catch {}
  } else {
    candidates.push('/usr/bin', '/usr/local/bin');
  }

  const exe = process.platform === 'win32' ? '.exe' : '';
  for (const dir of candidates) {
    const javac = path.join(dir, 'javac' + exe);
    const java = path.join(dir, 'java' + exe);
    if (fs.existsSync(javac) && fs.existsSync(java)) {
      return { javac, java };
    }
  }
  return null;
}

function normalizeJavaSource(rawCode) {
  const code = String(rawCode || '');
  const classMatches = [...code.matchAll(/\b(?:public\s+)?class\s+([A-Za-z_]\w*)/g)];
  if (!classMatches.length) {
    return {
      className: 'Main',
      source: `import java.util.*;\nimport java.util.stream.*;\n\npublic class Main {\n    public static void main(String[] args) throws Exception {\n${code}\n    }\n}\n`,
    };
  }
  const publicMatch = code.match(/\bpublic\s+class\s+([A-Za-z_]\w*)/);
  if (publicMatch) {
    return { className: publicMatch[1], source: code };
  }
  const mainClassMatch = code.match(/\bclass\s+([A-Za-z_]\w*)[^{]*\{[\s\S]*?public\s+static\s+void\s+main\s*\(/);
  return {
    className: mainClassMatch ? mainClassMatch[1] : classMatches[0][1],
    source: code,
  };
}

function runProcess(cmd, args, { cwd, stdin = '', timeoutMs = 8000 } = {}) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const child = spawn(cmd, args, {
      cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill('SIGKILL'); } catch {}
    }, timeoutMs);

    child.stdout.on('data', (chunk) => {
      if (stdout.length < 65536) stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      if (stderr.length < 65536) stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({
        exitCode: 1,
        stdout,
        stderr: stderr || err.message,
        timedOut,
        durationMs: Date.now() - t0,
      });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (timedOut) {
        stderr = (stderr ? stderr + '\n' : '') + `Execution timed out after ${timeoutMs / 1000}s.`;
      }
      resolve({
        exitCode: timedOut ? 124 : (code ?? 1),
        stdout,
        stderr,
        timedOut,
        durationMs: Date.now() - t0,
      });
    });

    if (stdin) child.stdin.write(stdin);
    child.stdin.end();
  });
}

async function runLocalJava(rawCode, stdin, jdk) {
  const { className, source } = normalizeJavaSource(rawCode);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jip-java-'));
  try {
    const srcPath = path.join(tmpDir, `${className}.java`);
    fs.writeFileSync(srcPath, source, 'utf8');

    const comp = await runProcess(jdk.javac, ['-encoding', 'UTF-8', `${className}.java`], {
      cwd: tmpDir,
      timeoutMs: 10000,
    });
    if (comp.exitCode !== 0) {
      return {
        ok: true,
        compiled: false,
        language: 'java',
        runtime: 'Local JDK',
        stdout: comp.stdout,
        stderr: '',
        compileError: comp.stderr || 'Compilation failed.',
        exitCode: comp.exitCode,
        execTimeMs: comp.durationMs,
      };
    }

    const exec = await runProcess(jdk.java, ['-Xmx128m', '-Dfile.encoding=UTF-8', '-cp', tmpDir, className], {
      cwd: tmpDir,
      stdin,
      timeoutMs: 6000,
    });
    return {
      ok: true,
      compiled: true,
      language: 'java',
      runtime: 'Local JDK',
      stdout: exec.stdout,
      stderr: exec.stderr,
      compileError: '',
      exitCode: exec.exitCode,
      execTimeMs: exec.durationMs,
    };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  }
}

async function runCloudJava(rawCode, stdin) {
  const { source } = normalizeJavaSource(rawCode);
  // Compiler Explorer compiles as example.java, so top-level class cannot be declared public.
  const cloudSource = source.replace(/\bpublic\s+(?=(?:final\s+|abstract\s+)?class\b)/g, '');
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 14000);
  try {
    const res = await fetch('https://godbolt.org/api/compiler/java2102/compile', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        source: cloudSource,
        lang: 'java',
        options: {
          compilerOptions: { executorRequest: true },
          executeParameters: { args: '', stdin: stdin || '' },
        },
      }),
      signal: ctrl.signal,
    });

    if (!res.ok) {
      return {
        ok: false,
        error: `Cloud Java compiler returned HTTP ${res.status}.`,
      };
    }
    const data = await res.json();
    const joinLines = (arr) => Array.isArray(arr) ? arr.map((x) => x.text || '').join('\n') : '';
    const buildErr = joinLines(data.buildResult && data.buildResult.stderr);
    const compileFailed = !data.didExecute && data.buildResult && data.buildResult.code !== 0;

    if (compileFailed) {
      return {
        ok: true,
        compiled: false,
        language: 'java',
        runtime: 'JDK 21 (Cloud)',
        stdout: '',
        stderr: '',
        compileError: buildErr || joinLines(data.stderr) || 'Compilation failed.',
        exitCode: data.buildResult.code || 1,
        execTimeMs: data.buildResult.execTime || data.execTime || 0,
      };
    }

    return {
      ok: true,
      compiled: true,
      language: 'java',
      runtime: 'JDK 21 (Cloud)',
      stdout: joinLines(data.stdout),
      stderr: joinLines(data.stderr),
      compileError: '',
      exitCode: data.code ?? 0,
      execTimeMs: data.execTime || 0,
    };
  } catch (err) {
    return {
      ok: false,
      error: err && err.name === 'AbortError'
        ? 'Cloud Java compiler timed out. Try running again.'
        : (err && err.message ? err.message : 'Cloud Java compiler unavailable.'),
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return sendJson(res, 405, { ok: false, error: 'Method not allowed.' });
  }

  const user = await requireAuth(req, res);
  if (!user) return;

  try {
    const body = await readJsonBody(req);
    const language = String(body.language || 'java').trim().toLowerCase();
    const code = typeof body.code === 'string' ? body.code : '';
    const stdin = typeof body.stdin === 'string' ? body.stdin : '';

    if (!code.trim()) {
      return sendJson(res, 400, { ok: false, error: 'Enter code to run.' });
    }
    if (code.length > MAX_CODE_LEN) {
      return sendJson(res, 400, { ok: false, error: 'Code exceeds 50 KB limit.' });
    }
    if (stdin.length > MAX_STDIN_LEN) {
      return sendJson(res, 400, { ok: false, error: 'Input (stdin) exceeds 10 KB limit.' });
    }

    if (language === 'java') {
      const jdk = findLocalJdkBin();
      const result = jdk
        ? await runLocalJava(code, stdin, jdk)
        : await runCloudJava(code, stdin);
      if (!result.ok) return sendJson(res, 502, result);
      return sendJson(res, 200, result);
    }

    return sendJson(res, 400, {
      ok: false,
      error: `Server compilation is only used for Java; ${language} runs directly in the browser.`,
    });
  } catch (err) {
    return sendJson(res, 500, { ok: false, error: err.message || 'Compiler error.' });
  }
};
