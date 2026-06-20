require('dotenv').config();
const http = require('http');

const port = Number(process.env.PORT || 3400);
const timeoutMs = 4000;

function fail(message) {
  console.error(message);
  process.exit(1);
}

const req = http.get({ host: '127.0.0.1', port, path: '/api/health', timeout: timeoutMs }, (res) => {
  let body = '';
  res.on('data', (chunk) => { body += chunk; });
  res.on('end', () => {
    if (res.statusCode !== 200) {
      fail(`healthcheck failed: HTTP ${res.statusCode} ${body}`);
      return;
    }
    try {
      const json = JSON.parse(body);
      if (!json.ok) fail(`healthcheck not ok: ${body}`);
      console.log(`customer-service ok on :${port}`);
    } catch (error) {
      fail(`healthcheck parse error: ${error.message}`);
    }
  });
});

req.on('timeout', () => {
  req.destroy(new Error('timeout'));
});

req.on('error', (error) => {
  fail(`healthcheck request failed: ${error.message}`);
});
