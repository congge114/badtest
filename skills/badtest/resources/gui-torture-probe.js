(() => {
  const viewport = { width: window.innerWidth, height: window.innerHeight };
  const horizontalOverflow = document.documentElement.scrollWidth > viewport.width + 1;
  const clippedControls = [];
  const occludedControls = [];
  const unlabeledControls = [];
  const brokenImages = [];
  const describe = element => ({
    tag: element.tagName.toLowerCase(),
    id: element.id || null,
    text: (element.innerText || element.getAttribute('aria-label') || '').trim().slice(0, 80),
  });
  const clips = value => value === 'hidden' || value === 'clip';
  const getLabelText = element => (element?.innerText || element?.textContent || '').trim();
  const hasLabel = element => {
    const direct = [element.innerText, ...['aria-label', 'title', 'alt'].map(name => element.getAttribute(name))];
    if (direct.some(value => value?.trim())) return true;
    const references = element.getAttribute('aria-labelledby')?.trim().split(/\s+/) ?? [];
    if (references.some(id => getLabelText(document.getElementById(id)))) return true;
    if (Array.from(element.labels ?? []).some(getLabelText)) return true;
    if (element.querySelector?.('img[alt]:not([alt=""])')) return true;
    return element.tagName.toLowerCase() === 'input' &&
      (/^(?:submit|reset)$/.test(element.type) || (element.type === 'button' && Boolean(element.value?.trim())));
  };

  const controls = document.querySelectorAll('button, a[href], input:not([type="hidden"]), select, textarea, [role="button"]');
  for (const control of controls) {
    const rect = control.getBoundingClientRect();
    const style = window.getComputedStyle(control);
    if (!rect.width || !rect.height || style.display === 'none' ||
        style.visibility === 'hidden' || style.visibility === 'collapse' || style.opacity === '0') continue;

    let clipped = rect.left < 0 || rect.top < 0 || rect.right > viewport.width || rect.bottom > viewport.height;
    let visible = true;
    for (let ancestor = control.parentElement; ancestor; ancestor = ancestor.parentElement) {
      const parentStyle = window.getComputedStyle(ancestor);
      if (parentStyle.display === 'none' || parentStyle.opacity === '0') {
        visible = false;
        break;
      }
      const clipX = clips(parentStyle.overflowX || parentStyle.overflow);
      const clipY = clips(parentStyle.overflowY || parentStyle.overflow);
      if (!clipX && !clipY) continue;
      const bounds = ancestor.getBoundingClientRect();
      const left = bounds.left + (ancestor.clientLeft ?? 0);
      const top = bounds.top + (ancestor.clientTop ?? 0);
      const right = ancestor.clientWidth === undefined ? bounds.right : left + ancestor.clientWidth;
      const bottom = ancestor.clientHeight === undefined ? bounds.bottom : top + ancestor.clientHeight;
      clipped ||= (clipX && (rect.left < left || rect.right > right)) ||
        (clipY && (rect.top < top || rect.bottom > bottom));
    }
    if (!visible) continue;
    if (clipped) clippedControls.push(describe(control));
    const cx = (rect.left + rect.right) / 2;
    const cy = (rect.top + rect.bottom) / 2;
    if (cx >= 0 && cx < viewport.width && cy >= 0 && cy < viewport.height) {
      const hit = document.elementFromPoint(cx, cy);
      if (hit && hit !== control && !control.contains(hit) && !hit.contains(control)) {
        occludedControls.push({ ...describe(control), occludedBy: describe(hit) });
      }
    }
    if (!hasLabel(control)) unlabeledControls.push(describe(control));
  }

  for (const img of document.querySelectorAll('img')) {
    if (img.complete && img.naturalWidth === 0) {
      brokenImages.push({ ...describe(img), src: img.currentSrc || img.getAttribute('src') });
    }
  }
  const summary = {
    horizontalOverflow,
    clippedControls: clippedControls.length,
    occludedControls: occludedControls.length,
    unlabeledControls: unlabeledControls.length,
    brokenImages: brokenImages.length,
  };
  return { viewport, horizontalOverflow, clippedControls, occludedControls, unlabeledControls, brokenImages, summary };
})();
