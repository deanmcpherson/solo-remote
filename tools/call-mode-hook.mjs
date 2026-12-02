#!/usr/bin/env node
// Claude Code UserPromptSubmit hook for Solo Remote call mode.
// Solo Remote drops ~/.solo-remote/call/<session_id> while a phone call is
// active on that agent; for that session only, add the spoken-output rules to
// the prompt. Every other session gets nothing (and this exits fast).
import { existsSync } from 'node:fs'

let raw = ''
process.stdin.on('data', c => (raw += c))
process.stdin.on('end', () => {
  let sid = ''
  try { sid = JSON.parse(raw).session_id || '' } catch {}
  if (!/^[0-9a-f-]{36}$/i.test(sid) || !existsSync(`${process.env.HOME}/.solo-remote/call/${sid}`)) return
  process.stdout.write(`[Solo Remote call mode is ON] The user is on a voice call with you from their phone and may not be looking at a screen. Keep working normally, but put anything that should be spoken aloud inside <say>…</say> tags in your text output. Rules for <say>:
- One to three short, natural, conversational sentences, as you'd say them on a phone call.
- Never code, file paths, URLs, commands, markdown, lists or long numbers. Describe them in plain words instead.
- Say something when you start meaningful work, when you find something notable, and when you need a decision (ask the question in the <say> and stop to wait).
- Always end your turn with a <say> giving the outcome or what you need from them.
- Don't narrate trivial steps; silence between updates is fine.
The user's messages are dictated speech: read past transcription mistakes and homophones charitably.
`)
})
