// ── Chat ─────────────────────────────────────────────────────────────────────
//
// The chat of the project that is open — typed, or spoken through the
// microphone button or by holding Space — with replies optionally read aloud.
// A question about the project is answered; an instruction is carried out by
// one cloop command, shown under the reply (Task 20536). Fetched on the tab's
// first open since Task 20456, markup included; it was 16-chat.js and the
// voice half of 17-assistant.js.
//
// A spoken message is transcribed and then sent as if typed, to the same
// project, so it is answered or carried out the same way. It used to go to
// /api/voice, which ran whatever it heard in the hub's own directory and could
// only map speech onto a handful of commands.
//
// It runs outside the dashboard's IIFE, so it is handed the helpers it calls,
// and the only name it puts on window is the factory. open() reads the history
// afresh on every visit. The Space push-to-talk listeners are the document's,
// added when the tab is first opened and acting only while it is on screen.
(function () {
  'use strict';

  window.cloopChatPanel = function (h) {
    const {esc, toast, pUrl, authHeaders, harnessRefused, refreshState, api, apiMethod, parse} = h;

    let chatTtsEnabled = false;
    let chatVoiceMediaRecorder = null;
    let chatVoiceChunks = [];
    let chatVoiceRecording = false;
    let chatVoiceBlob = null;
    let spaceVoiceActive = false;
    // One message at a time: each reply is given the conversation before it.
    let chatBusy = false;

    // Restore TTS preference; the markup below draws the box checked to match.
    chatTtsEnabled = localStorage.getItem('cloop_chat_tts') === 'true';

    const WELCOME =
      '<div class="chat-welcome">' +
      '<div class="chat-welcome-icon">💬</div>' +
      '<div class="chat-welcome-title">Chat about this project</div>' +
      '<div class="chat-welcome-text">Ask about its plan, tasks, results or code, or tell it what to do.<br>' +
      'Examples: <em>"what is left to do?"</em>, <em>"why did task 3 fail?"</em>, ' +
      '<em>"where is the login handled?"</em>, <em>"add a task to fix the login bug"</em></div>' +
      '</div>';

    // errOf is the reason in a refusal or error body: a string, or the
    // hub's structured {"error":{"code","message"}}.
    const errOf = d => !d ? '' : typeof d.error === 'string' ? d.error :
      (d.error && d.error.message) || d.message || '';

    function toggleTTS() {
      const enabled = chatTtsEnabled = !!this.checked;
      localStorage.setItem('cloop_chat_tts', enabled ? 'true' : 'false');
      if (!enabled && window.speechSynthesis) window.speechSynthesis.cancel();
    }

    function speakText(text) {
      if (!chatTtsEnabled || !window.speechSynthesis) return;
      window.speechSynthesis.cancel();
      const utt = new SpeechSynthesisUtterance(text);
      utt.rate = 1.05;
      window.speechSynthesis.speak(utt);
    }

    function chatFmtTime(ts) {
      const d = ts ? new Date(ts) : new Date();
      return d.toLocaleTimeString(undefined, {hour:'2-digit', minute:'2-digit'});
    }

    function appendChatBubble(role, content, opts) {
      const box = document.getElementById('chatMessages');
      if (!box) return;
      const welcome = box.querySelector('.chat-welcome');
      if (welcome) welcome.remove();

      const row = document.createElement('div');
      row.className = 'chat-bubble-row ' + role;
      const initials = role === 'user' ? 'U' : 'AI';
      const action   = (opts && opts.action) ? opts.action : '';
      const ts       = (opts && opts.ts)     ? opts.ts     : null;
      const isError  = opts && opts.error;

      row.innerHTML =
        '<div class="chat-avatar ' + role + '">' + initials + '</div>' +
        '<div>' +
          '<div class="chat-bubble ' + role + (isError ? ' error' : '') + '">' +
            esc(content) +
            (action ? '<br><span class="chat-bubble-action">$ cloop ' + esc(action) + '</span>' : '') +
          '</div>' +
          '<div class="chat-bubble-time">' + chatFmtTime(ts) + '</div>' +
        '</div>';

      box.appendChild(row);
      box.scrollTop = box.scrollHeight;
      return row;
    }

    function showChatThinking(label) {
      const box = document.getElementById('chatMessages');
      if (!box) return null;
      const el = document.createElement('div');
      el.className = 'chat-thinking';
      el.id = 'chatThinking';
      el.innerHTML = '<span class="spinner"></span> ' + esc(label || 'Thinking…');
      box.appendChild(el);
      box.scrollTop = box.scrollHeight;
      return el;
    }

    function removeChatThinking() {
      const el = document.getElementById('chatThinking');
      if (el) el.remove();
    }

    // sendChatMessage posts one message to the open project's chat and shows
    // the reply: an answer, or what a command printed with the command under
    // it. spoken says the user's bubble is already on screen.
    async function sendChatMessage(msg, spoken) {
      if (!spoken) appendChatBubble('user', msg, {ts: new Date()});
      chatBusy = true;
      showChatThinking();
      try {
        // api() decodes through parseAPIResponse: a 401 reopens sign-in, a 403
        // is explained in a toast, and a structured error is flattened.
        const data = (await api(pUrl('/api/chat'), {message: msg})) || {};
        removeChatThinking();
        // A refusal (no Claude login where the project runs, strict mode with
        // nowhere to run) is JSON with the reason; the first opens the dialog
        // that grants a credential.
        harnessRefused(data);
        const content = data.response || (data.ok ? 'Done.' : (errOf(data) || 'Error'));
        appendChatBubble('assistant', content, {ts: new Date(), error: !data.ok, action: data.action});
        if (data.ok) speakText(content);
        // An answer changes nothing; a command may have changed the plan.
        if (data.ok && data.kind !== 'answer') refreshState();
      } catch(err) {
        // A 401 has opened the sign-in already.
        if (err.message !== '401') appendChatBubble('assistant', 'Request failed: ' + err.message, {ts: new Date(), error: true});
      } finally {
        removeChatThinking();
        chatBusy = false;
      }
    }

    async function submitChat() {
      if (chatBusy) return;
      const input = document.getElementById('chatInput');
      if (!input) return;
      const msg = input.value.trim();
      if (!msg) return;
      input.value = '';
      await sendChatMessage(msg, false);
    }

    // clearChatHistory starts a new conversation. The next reply is given the
    // conversation before it, so clearing the screen clears that on the hub
    // too, which is why it asks first.
    function clearChatHistory() {
      if (!confirm('Clear this conversation? The chat forgets it, and your next message starts a new one.')) return;
      const box = document.getElementById('chatMessages');
      if (box) box.innerHTML = WELCOME;
      apiMethod('DELETE', pUrl('/api/chat/history')).catch(() => {});
    }

    function loadChatHistory() {
      api(pUrl('/api/chat/history')).then(history => {
        const box = document.getElementById('chatMessages');
        if (!box || chatBusy) return;
        if (!Array.isArray(history) || !history.length) { box.innerHTML = WELCOME; return; }
        box.innerHTML = '';
        history.forEach(m => appendChatBubble(m.role, m.content, {ts: m.timestamp, action: m.action}));
      }).catch(() => {});
    }

    // ── Chat voice ────────────────────────────────────────────────────────────────

    async function toggleChatVoice() {
      if (chatVoiceRecording) { stopChatVoice(); return; }
      await startChatVoice();
    }

    async function startChatVoice() {
      if (chatBusy) return;
      try {
        const stream = await navigator.mediaDevices.getUserMedia({audio: true});
        chatVoiceChunks = []; chatVoiceBlob = null;
        const mimeType = MediaRecorder.isTypeSupported('audio/webm;codecs=opus')
          ? 'audio/webm;codecs=opus'
          : (MediaRecorder.isTypeSupported('audio/ogg') ? 'audio/ogg' : '');
        chatVoiceMediaRecorder = new MediaRecorder(stream, mimeType ? {mimeType} : {});
        chatVoiceMediaRecorder.ondataavailable = e => { if (e.data.size > 0) chatVoiceChunks.push(e.data); };
        chatVoiceMediaRecorder.onstop = () => {
          stream.getTracks().forEach(t => t.stop());
          const ext = (chatVoiceMediaRecorder.mimeType || '').includes('ogg') ? 'ogg' : 'webm';
          chatVoiceBlob = new Blob(chatVoiceChunks, {type: chatVoiceMediaRecorder.mimeType || 'audio/webm'});
          chatVoiceBlob._ext = ext;
          chatVoiceRecording = false;
          document.getElementById('chatMicBtn').classList.remove('recording');
          document.getElementById('chatVoiceBar').style.display = 'none';
          sendChatVoice();
        };
        chatVoiceMediaRecorder.start(200);
        chatVoiceRecording = true;
        document.getElementById('chatMicBtn').classList.add('recording');
        document.getElementById('chatVoiceBar').style.display = 'flex';
      } catch(err) {
        toast('Microphone error: ' + err.message, 'err');
      }
    }

    function stopChatVoice() {
      if (chatVoiceMediaRecorder && chatVoiceMediaRecorder.state !== 'inactive') chatVoiceMediaRecorder.stop();
    }

    function cancelChatVoice() {
      // Dropped before the recorder stops, so its onstop has nothing to send.
      chatVoiceChunks = [];
      const rec = chatVoiceMediaRecorder;
      chatVoiceMediaRecorder = null;
      if (rec) {
        rec.onstop = () => { (rec.stream && rec.stream.getTracks ? rec.stream.getTracks() : []).forEach(t => t.stop()); };
        if (rec.state !== 'inactive') rec.stop();
      }
      chatVoiceBlob = null;
      chatVoiceRecording = false;
      document.getElementById('chatMicBtn').classList.remove('recording');
      document.getElementById('chatVoiceBar').style.display = 'none';
    }

    // dictationAvailable asks once whether the hub transcribes speech itself
    // (the speech-to-text key in Settings), the way the task field's Dictate
    // button does.
    let dictation = null;
    function dictationAvailable() {
      if (!dictation) {
        dictation = api(pUrl('/api/dictate')).then(d => !!(d && d.available)).catch(() => false);
      }
      return dictation;
    }

    // transcribe turns a recording into text: the hub's own transcription
    // when it has it, otherwise `cloop listen --dry-run` through /api/voice,
    // whose output quotes what it heard. Neither runs anything.
    async function transcribe(blob) {
      const ext = blob._ext || 'webm';
      const form = new FormData();
      form.append('audio', blob, 'recording.' + ext);
      const headers = authHeaders();
      delete headers['Content-Type']; // FormData sets its own boundary
      // Multipart, so not through api(); parse is the same parseAPIResponse.
      if (await dictationAvailable()) {
        const data = (await parse(await fetch(pUrl('/api/transcribe'), {method: 'POST', headers, body: form}))) || {};
        if (data.text) return {text: String(data.text).trim()};
        return {text: '', error: errOf(data) || 'Transcription failed'};
      }
      const data = (await parse(await fetch(pUrl('/api/voice'), {method: 'POST', headers, body: form}))) || {};
      const heard = String(data.output || '').split('\n').map(l => l.trim())
        .find(l => l.length > 1 && l.startsWith('"') && l.endsWith('"'));
      if (heard) {
        try { return {text: String(JSON.parse(heard)).trim()}; } catch (e) { return {text: heard.slice(1, -1).trim()}; }
      }
      return {text: '', error: errOf(data) || data.output || 'Transcription failed'};
    }

    async function sendChatVoice() {
      const blob = chatVoiceBlob;
      chatVoiceBlob = null;
      if (!blob || !blob.size || chatBusy) return;
      chatBusy = true;
      const row = appendChatBubble('user', '\u{1F3A4} Transcribing…', {ts: new Date()});
      showChatThinking('Transcribing…');
      let heard;
      try {
        heard = await transcribe(blob);
      } catch (err) {
        // A 401 has opened the sign-in already.
        heard = {text: '', error: err.message === '401' ? '' : 'Transcription failed: ' + err.message};
      }
      removeChatThinking();
      chatBusy = false;
      const bubble = row && row.querySelector('.chat-bubble');
      if (!heard.text) {
        if (bubble) bubble.textContent = '\u{1F3A4} (not understood)';
        if (heard.error) appendChatBubble('assistant', heard.error, {ts: new Date(), error: true});
        return;
      }
      if (bubble) bubble.textContent = '\u{1F3A4} ' + heard.text;
      await sendChatMessage(heard.text, true);
    }

    // ── Space push-to-talk (Chat tab only) ───────────────────────────────────────

    document.addEventListener('keydown', async function(e) {
      if (h.tab() !== 'chat') return;
      if (e.code !== 'Space') return;
      const tag = ((e.target && e.target.tagName) || '').toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'BUTTON') return;
      if (spaceVoiceActive || chatVoiceRecording) return;
      e.preventDefault();
      spaceVoiceActive = true;
      await startChatVoice();
    });

    document.addEventListener('keyup', function(e) {
      if (e.code !== 'Space') return;
      if (!spaceVoiceActive) return;
      spaceVoiceActive = false;
      if (chatVoiceRecording) stopChatVoice();
    });

    // pinToNewest keeps the newest message in view while the list changes
    // size — a bar appearing above the chat, the recording bar below it, the
    // window resized — for a reader who was at the newest message (Task
    // 20492). One who scrolled up to an older one is left where they were.
    function pinToNewest(box) {
      let atEnd = true;
      box.addEventListener('scroll', () => { atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 4; });
      new ResizeObserver(() => { if (atEnd) box.scrollTop = box.scrollHeight; }).observe(box);
    }

    const fns = h.mount({open: loadChatHistory, toggleTTS, clear: clearChatHistory, toggleVoice: toggleChatVoice, submit: submitChat, stopVoice: stopChatVoice, cancelVoice: cancelChatVoice}, 'chat', `
    <div class="chat-layout">
      <div class="chat-header">
        <span class="section-title" style="margin:0">AI Chat</span>
        <span class="chat-hint">Ask about this project or tell it what to do — or hold <kbd>Space</kbd> to talk</span>
        <div style="display:flex;gap:6px;align-items:center;margin-left:auto">
          <label class="chat-tts-label" title="Read responses aloud">
            <input type="checkbox" id="chatTtsToggle" data-change="toggleTTS"${chatTtsEnabled ? ' checked' : ''}> TTS
          </label>
          <button class="btn" style="padding:4px 10px;font-size:12px" data-act="clear" title="Start a new conversation">Clear</button>
        </div>
      </div>
      <div class="chat-messages" id="chatMessages">${WELCOME}</div>
      <div class="chat-input-bar">
        <button class="btn mic chat-mic-btn" id="chatMicBtn" data-act="toggleVoice" title="Hold Space or click to record a question or an instruction">
          <svg viewBox="0 0 16 16" fill="currentColor" width="14" height="14"><path d="M5 3a3 3 0 0 1 6 0v5a3 3 0 0 1-6 0V3z"/><path d="M3.5 6.5A.5.5 0 0 1 4 7v1a4 4 0 0 0 8 0V7a.5.5 0 0 1 1 0v1a5 5 0 0 1-4.5 4.975V15h2.5a.5.5 0 0 1 0 1h-6a.5.5 0 0 1 0-1H7.5v-2.025A5 5 0 0 1 3 8V7a.5.5 0 0 1 .5-.5z"/></svg>
        </button>
        <input class="form-input chat-input" id="chatInput" placeholder="Ask about this project, or tell it what to do…"
               data-enter="submit">
        <button class="btn primary" data-act="submit" style="flex-shrink:0">
          <svg viewBox="0 0 16 16" fill="currentColor" width="13" height="13"><path d="M15.854.146a.5.5 0 0 1 .11.54l-5.819 14.547a.75.75 0 0 1-1.329.124l-3.178-4.995L.643 7.184a.75.75 0 0 1 .124-1.33L15.314.037a.5.5 0 0 1 .54.11z"/></svg>
          Send
        </button>
      </div>
      <div class="chat-voice-bar" id="chatVoiceBar" style="display:none">
        <span class="chat-voice-indicator">
          <span class="live-dot connected" style="width:6px;height:6px"></span>
          Recording...
        </span>
        <button class="btn danger" style="padding:4px 10px;font-size:12px" data-act="stopVoice">Stop &amp; Send</button>
        <button class="btn" style="padding:4px 10px;font-size:12px" data-act="cancelVoice">Cancel</button>
      </div>
    </div>
    `);
    pinToNewest(document.getElementById('chatMessages'));
    return fns;
  };
})();
