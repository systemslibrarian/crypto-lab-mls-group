import { TranscriptEntry } from '../group/group-state';
import { memberName } from '../group/members';

export function renderTranscriptPanel(entries: TranscriptEntry[]): HTMLDivElement {
  const root = document.createElement('div');
  root.className = 'transcript-list';
  // role="log" is a live region that also supports an accessible name, so the
  // aria-live / aria-relevant / aria-label attributes below are all permitted
  // (a bare generic <div> prohibits aria-label -> aria-prohibited-attr).
  root.setAttribute('role', 'log');
  root.setAttribute('aria-live', 'polite');
  root.setAttribute('aria-label', 'Protocol event transcript');
  root.setAttribute('aria-relevant', 'additions');
  root.setAttribute('tabindex', '0');

  for (const item of entries) {
    const row = document.createElement('article');
    row.className = 'transcript-item';
    const head = document.createElement('div');
    head.innerHTML = `<strong>${item.kind.toUpperCase()}</strong> • epoch ${item.epoch}${item.generation ? ` • gen ${item.generation}` : ''}${item.senderLeaf !== undefined ? ` • ${memberName(item.senderLeaf)} (leaf ${item.senderLeaf})` : ''}`;
    const body = document.createElement('div');
    body.textContent = `${item.summary}: ${item.detail}`;
    row.appendChild(head);
    row.appendChild(body);
    if (item.tag) {
      const tag = document.createElement('small');
      tag.textContent = `AEAD tag: ${item.tag}`;
      row.appendChild(tag);
    }
    if (item.reuseGuard) {
      const guard = document.createElement('small');
      guard.textContent = `Received reuse guard: ${item.reuseGuard}`;
      guard.style.display = 'block';
      row.appendChild(guard);
    }
    if (item.ciphertext) {
      const ct = document.createElement('small');
      ct.textContent = `ciphertext: ${item.ciphertext}`;
      ct.style.display = 'block';
      row.appendChild(ct);
    }
    root.appendChild(row);
  }

  return root;
}
