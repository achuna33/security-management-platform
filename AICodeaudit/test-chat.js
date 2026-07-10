const http = require('http');

function httpRequest(options, body) {
  return new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => data += chunk);
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function main() {
  // Step 1: Login
  console.log('=== Step 1: Login ===');
  const loginBody = JSON.stringify({ username: 'admin', password: '123456' });
  const loginRes = await httpRequest({
    host: 'localhost', port: 8080,
    path: '/api/auth/login', method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(loginBody) }
  }, loginBody);
  
  console.log('Login status:', loginRes.status);
  console.log('Login response:', loginRes.body.substring(0, 500));

  if (loginRes.status !== 200) {
    console.error('Login failed!');
    return;
  }

  const loginData = JSON.parse(loginRes.body);
  const token = loginData.token || loginData.accessToken || loginData.data?.token;
  console.log('Token:', token ? token.substring(0, 50) + '...' : 'NOT FOUND');
  console.log('Login data keys:', Object.keys(loginData));

  if (!token) {
    console.error('No token found in response!');
    return;
  }

  // Step 2: Test /chat SSE endpoint
  console.log('\n=== Step 2: Test /chat SSE endpoint ===');
  const chatPath = `/api/ai-audit/chat?message=%E4%BD%A0%E5%A5%BD&userId=admin&token=${encodeURIComponent(token)}`;
  
  const events = [];
  let fullAnswerReceived = false;
  let totalChunks = 0;

  await new Promise((resolve, reject) => {
    const req = http.request({
      host: 'localhost', port: 8080,
      path: chatPath, method: 'GET',
      headers: { 'Accept': 'text/event-stream', 'Cache-Control': 'no-cache' }
    }, (res) => {
      console.log('SSE Connection status:', res.statusCode);
      
      if (res.statusCode !== 200) {
        let body = '';
        res.on('data', d => body += d);
        res.on('end', () => {
          console.error('Error response:', body.substring(0, 300));
          resolve();
        });
        return;
      }

      let buffer = '';

      res.on('data', (chunk) => {
        buffer += chunk.toString();
        const lines = buffer.split('\n');
        buffer = lines.pop(); // keep incomplete line

        let currentEvent = null;
        let dataBuilder = '';

        for (const line of lines) {
          if (line.startsWith('event:')) {
            currentEvent = line.substring(6).trim();
          } else if (line.startsWith('data:')) {
            dataBuilder += line.substring(5).trim();
          } else if (line === '') {
            if (dataBuilder) {
              try {
                const data = JSON.parse(dataBuilder);
                events.push({ event: currentEvent || 'message', data });

                if (data.fullAnswer !== undefined && data.fullAnswer !== null && data.fullAnswer !== '') {
                  fullAnswerReceived = true;
                  totalChunks++;
                  process.stdout.write('\r[chunk ' + totalChunks + '] fullAnswer length: ' + data.fullAnswer.length + '  ');
                } else if (data.thinking) {
                  console.log('\n[thinking]', data.thinking);
                }

                if (data.event === 'message_end' || currentEvent === 'complete') {
                  console.log('\n\n=== Complete event received ===');
                  if (data.conversation_id) {
                    console.log('Conversation ID:', data.conversation_id);
                  }
                }
              } catch (e) {
                // ignore parse errors
              }
              dataBuilder = '';
              currentEvent = null;
            }
          }
        }
      });

      res.on('end', () => {
        console.log('\n\n=== SSE Stream ended ===');
        resolve();
      });

      res.on('error', reject);

      // Timeout after 30s
      setTimeout(() => {
        res.destroy();
        resolve();
      }, 30000);
    });

    req.on('error', reject);
    req.end();
  });

  // Summary
  console.log('\n=== Summary ===');
  console.log('Total SSE events received:', events.length);
  console.log('fullAnswer field present in stream:', fullAnswerReceived);
  console.log('Total chunks with fullAnswer:', totalChunks);

  const messageEvents = events.filter(e => e.data && e.data.fullAnswer);
  if (messageEvents.length > 0) {
    const lastEvent = messageEvents[messageEvents.length - 1];
    console.log('\n--- Final fullAnswer (last chunk) ---');
    console.log(lastEvent.data.fullAnswer);
    console.log('-------------------------------------');
    console.log('Length:', lastEvent.data.fullAnswer.length, 'chars');
  } else {
    console.log('WARNING: No events with fullAnswer found!');
    console.log('All events received:');
    events.slice(0, 5).forEach((e, i) => {
      console.log(`  Event ${i}: name=${e.event}, keys=${Object.keys(e.data || {}).join(',')}`);
    });
  }
}

main().catch(console.error);
