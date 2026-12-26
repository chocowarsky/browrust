/// JavaScript extractor executed inside the target page via `Runtime.evaluate`.
///
/// Features:
/// - Pierces open Shadow DOM roots.
/// - Detects active `<dialog open>`, `[aria-modal="true"]`, or top-layer fixed modal overlays
///   and marks background controls occluded so agents never misclick decoy buttons.
/// - Recognizes non-semantic clickable controls (`<div onclick>`, `[role="button"]`,
///   `cursor: pointer` elements).
/// - Strips CSS-hidden text / prompt-injection traps (`display:none`, `visibility:hidden`,
///   `opacity:0`, `font-size:0`, `aria-hidden="true"`, offscreen positioning).
/// - Tags live DOM nodes with deterministic `data-browrust-ref="e1".."eN"` attributes.
pub const DOM_EXTRACT_JS: &str = r#"(() => {
  const MAX_INTERACTIVE = 120;
  const IGNORE_TAGS = new Set(['SCRIPT','STYLE','NOSCRIPT','SVG','TEMPLATE','IFRAME','OBJECT','EMBED','HEAD']);

  // Clear previous refs so re-snapshots stay deterministic.
  document.querySelectorAll('[data-browrust-ref]').forEach(el => el.removeAttribute('data-browrust-ref'));

  function isHidden(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.hasAttribute('hidden')) return true;
    if ((el.getAttribute('aria-hidden') || '').toLowerCase() === 'true') return true;
    if (el.tagName === 'DIALOG' && !el.hasAttribute('open')) return true;
    const style = window.getComputedStyle(el);
    if (!style) return false;
    if (style.display === 'none' || style.visibility === 'hidden') return true;
    if (parseFloat(style.opacity || '1') === 0) return true;
    if (parseFloat(style.fontSize || '12') === 0) return true;
    if (style.position === 'fixed' || style.position === 'absolute') {
      const rect = el.getBoundingClientRect();
      if (rect.right < -50 || rect.bottom < -50) return true;
    }
    return false;
  }

  function findActiveModal() {
    const dialogs = Array.from(document.querySelectorAll('dialog[open]')).filter(el => !isHidden(el));
    if (dialogs.length > 0) return dialogs[dialogs.length - 1];

    const ariaModals = Array.from(document.querySelectorAll('[aria-modal="true"], [role="dialog"]'))
      .filter(el => !isHidden(el))
      .filter(el => {
        const r = el.getBoundingClientRect();
        return r.width > 80 && r.height > 40;
      });
    if (ariaModals.length > 0) return ariaModals[ariaModals.length - 1];

    // Heuristic for custom CSS fixed overlay modals.
    const candidates = Array.from(document.querySelectorAll('div, section, aside')).filter(el => {
      if (isHidden(el)) return false;
      const cs = window.getComputedStyle(el);
      if (cs.position !== 'fixed') return false;
      const z = parseInt(cs.zIndex || '0', 10);
      if (isNaN(z) || z < 50) return false;
      const r = el.getBoundingClientRect();
      return r.width >= 200 && r.height >= 100 && el.querySelector('button, [role="button"], input, a');
    });
    if (candidates.length > 0) {
      candidates.sort((a, b) => (parseInt(getComputedStyle(b).zIndex || '0', 10) - parseInt(getComputedStyle(a).zIndex || '0', 10)));
      return candidates[0];
    }
    return null;
  }

  const activeModal = findActiveModal();
  const modalLabel = activeModal
    ? (activeModal.getAttribute('aria-label') || activeModal.id || activeModal.getAttribute('role') || 'modal')
    : null;

  function isInsideModal(el) {
    return activeModal ? activeModal.contains(el) : false;
  }

  function isVisibleTextNode(node) {
    const txt = (node.nodeValue || '').replace(/\s+/g, ' ').trim();
    return txt.length > 0 ? txt : '';
  }

  function collectText(el) {
    const parts = [];
    function rec(node) {
      if (!node) return;
      if (node.nodeType === 3) {
        const t = isVisibleTextNode(node);
        if (t) parts.push(t);
        return;
      }
      if (node.nodeType !== 1) return;
      if (IGNORE_TAGS.has(node.tagName) || isHidden(node)) return;
      if (node.shadowRoot) {
        for (const c of node.shadowRoot.childNodes) rec(c);
      }
      for (const c of node.childNodes) rec(c);
    }
    rec(el);
    return parts.join(' ').replace(/\s+/g, ' ').trim();
  }

  function isInteractive(el) {
    const tag = el.tagName;
    if (tag === 'INPUT' && (el.type || '').toLowerCase() === 'hidden') return false;
    if (['A','BUTTON','INPUT','SELECT','TEXTAREA'].includes(tag)) return true;
    const role = (el.getAttribute('role') || '').toLowerCase();
    if (['button','link','checkbox','radio','tab','menuitem','textbox','combobox','switch'].includes(role)) return true;
    if (el.hasAttribute('onclick')) return true;
    if (['DIV','SPAN','LI'].includes(tag)) {
      const cs = window.getComputedStyle(el);
      if (cs && cs.cursor === 'pointer') {
        const txt = collectText(el);
        const childClickable = el.querySelector('a, button, input, select, [role="button"]');
        if (!childClickable && txt.length > 0 && txt.length <= 60) return true;
      }
    }
    return false;
  }

  const interactive = [];
  let refCounter = 1;
  const mdLines = [];
  const seenBlocks = new Set();

  function addLine(line) {
    const trimmed = (line || '').trim();
    if (!trimmed) return;
    if (mdLines.length > 0 && mdLines[mdLines.length - 1] === trimmed) return;
    mdLines.push(trimmed);
  }

  function walk(el) {
    if (!el || el.nodeType !== 1) return;
    if (IGNORE_TAGS.has(el.tagName) || isHidden(el)) return;

    const tag = el.tagName;
    const inModal = isInsideModal(el);

    if (interactive.length < MAX_INTERACTIVE && isInteractive(el)) {
      // When a modal is active, prioritize modal controls and skip occluded background controls.
      if (!activeModal || inModal) {
        const ref = 'e' + refCounter++;
        el.setAttribute('data-browrust-ref', ref);
        const roleAttr = (el.getAttribute('role') || '').toLowerCase();
        const inputType = tag === 'INPUT' ? ((el.type || 'text').toLowerCase()) : null;
        const role = roleAttr || (tag === 'A' ? 'link' : tag === 'INPUT' ? inputType : (tag === 'SELECT' ? 'select' : (tag === 'TEXTAREA' ? 'textbox' : 'button')));
        let name = el.getAttribute('aria-label')
          || el.getAttribute('placeholder')
          || el.getAttribute('title')
          || (tag === 'INPUT' || tag === 'TEXTAREA' ? '' : collectText(el))
          || el.getAttribute('name')
          || el.id
          || '';
        name = name.replace(/\s+/g, ' ').trim().slice(0, 80);
        const href = tag === 'A' && el.href && !el.href.startsWith('javascript:') ? el.href : null;
        let value = null;
        if (tag === 'INPUT' || tag === 'TEXTAREA') {
          if (inputType !== 'password') value = (el.value || '').slice(0, 60);
        } else if (tag === 'SELECT') {
          value = (el.value || '').slice(0, 60);
        }
        const disabled = !!el.disabled || (el.getAttribute('aria-disabled') || '').toLowerCase() === 'true';
        const selector = el.id ? ('#' + el.id) : (el.getAttribute('name') ? (tag.toLowerCase() + '[name="' + el.getAttribute('name') + '"]') : null);

        interactive.push({
          ref: '@' + ref,
          tag: tag.toLowerCase(),
          role,
          name,
          href,
          input_type: inputType,
          value,
          selector,
          disabled,
          in_modal: inModal
        });
      }
    }

    if (/^H[1-6]$/.test(tag)) {
      const level = parseInt(tag[1], 10);
      const t = collectText(el);
      if (t) addLine('#'.repeat(level) + ' ' + t);
      return;
    }

    if (tag === 'P' || tag === 'BLOCKQUOTE' || tag === 'LI' || tag === 'LABEL') {
      const t = collectText(el);
      if (t && !seenBlocks.has(t)) {
        seenBlocks.add(t);
        addLine(tag === 'LI' ? ('- ' + t) : t);
      }
    }

    if (tag === 'TR') {
      const cells = Array.from(el.querySelectorAll('th,td'))
        .filter(c => !isHidden(c))
        .map(c => collectText(c));
      if (cells.length > 0) addLine(cells.join(' | '));
      return;
    }

    if (el.shadowRoot) {
      for (const child of el.shadowRoot.children) walk(child);
    }

    for (const child of el.children) walk(child);
  }

  // If a modal is open, extract modal content first so it dominates the snapshot cleanly.
  if (activeModal) {
    walk(activeModal);
  } else if (document.body) {
    walk(document.body);
  }

  const structured = {};
  const jsonLd = [];
  document.querySelectorAll('script[type="application/ld+json"]').forEach(s => {
    try { jsonLd.push(JSON.parse(s.textContent || '')); } catch (_) {}
  });
  if (jsonLd.length > 0) structured.json_ld = jsonLd.slice(0, 8);

  const canonicalEl = document.querySelector('link[rel="canonical"]');
  return {
    url: location.href,
    title: (document.title || '').trim(),
    canonical_url: canonicalEl ? canonicalEl.href : null,
    markdown: mdLines.join('\n'),
    interactive,
    active_modal: modalLabel,
    structured_json: Object.keys(structured).length > 0 ? structured : null
  };
})()"#;
