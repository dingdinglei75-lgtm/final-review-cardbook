(() => {
  'use strict';

  const STORAGE_KEY_PASS = 'cardbook_private_pass_v1';
  const STORAGE_KEY_SEEN = 'cardbook_seen_cards_v1';

  const state = {
    vault: null,           // 解密后的完整数据 { config, batches, figures }
    activeTab: 'today',
    selectedBatchDate: null,
    seenIds: new Set(),
    // 阅读器状态
    readerOpen: false,
    deckCards: [],
    deckIndex: 0,
    deckMode: 'subject',   // 'subject' | 'library'
    deckSubjectId: null,
    deckBatchDate: null,
    deckGroupFilter: 0,    // 0 = 全部20张，1..4 = 单组5张
    subjectAllCards: [],
    // 手势滑动状态
    touchStartX: 0,
    touchStartY: 0,
    touchDeltaX: 0,
    isHorizontalSwipe: false,
  };

  const el = {
    viewLock: document.getElementById('view-lock'),
    shellMain: document.getElementById('shell-main'),
    unlockForm: document.getElementById('unlock-form'),
    passInput: document.getElementById('passcode-input'),
    rememberCheck: document.getElementById('remember-device'),
    unlockBtn: document.getElementById('unlock-btn'),
    unlockError: document.getElementById('unlock-error'),
    btnLock: document.getElementById('btn-lock'),

    topbarHome: document.getElementById('topbar-home'),
    beijingClock: document.getElementById('beijing-clock'),
    modeTabs: Array.from(document.querySelectorAll('.mode-tab')),

    viewToday: document.getElementById('view-today'),
    dateBanner: document.getElementById('date-status-banner'),
    summaryStrip: document.getElementById('batch-summary-strip'),
    activeBatchTag: document.getElementById('active-batch-tag'),
    subjectList: document.getElementById('subject-list'),

    viewLibrary: document.getElementById('view-library'),
    searchKeyword: document.getElementById('search-keyword'),
    filterDate: document.getElementById('filter-date'),
    filterSubject: document.getElementById('filter-subject'),
    libraryCount: document.getElementById('library-count'),
    btnOpenFiltered: document.getElementById('btn-open-filtered-deck'),
    libraryResults: document.getElementById('library-results'),

    viewBatches: document.getElementById('view-batches'),
    batchesList: document.getElementById('batches-list'),

    viewReader: document.getElementById('view-reader'),
    btnBackDir: document.getElementById('btn-back-dir'),
    readerSubject: document.getElementById('reader-subject'),
    readerSubmeta: document.getElementById('reader-submeta'),
    readerCounter: document.getElementById('reader-counter'),
    readerProgressFill: document.getElementById('reader-progress-fill'),
    readerGroupBar: document.getElementById('reader-group-bar'),
    cardStage: document.getElementById('card-stage'),
    cardSheet: document.getElementById('card-sheet'),
    cardBadgeGroup: document.getElementById('card-badge-group'),
    cardBadgeDate: document.getElementById('card-badge-date'),
    cardTitle: document.getElementById('card-title'),
    cardObjective: document.getElementById('card-objective'),
    cardPoints: document.getElementById('card-points'),
    cardFigureBox: document.getElementById('card-figure-box'),
    cardFigureTrigger: document.getElementById('card-figure-trigger'),
    cardFigureImg: document.getElementById('card-figure-img'),
    cardFigureCaption: document.getElementById('card-figure-caption'),
    cardConfusionLabel: document.getElementById('card-confusion-label'),
    cardConfusionText: document.getElementById('card-confusion-text'),
    cardSourceText: document.getElementById('card-source-text'),
    btnPrev: document.getElementById('btn-prev'),
    btnNext: document.getElementById('btn-next'),
    readerPosDetail: document.getElementById('reader-position-detail'),

    lightbox: document.getElementById('lightbox'),
    lightboxImg: document.getElementById('lightbox-img'),
    lightboxCaption: document.getElementById('lightbox-caption'),
    lightboxClose: document.getElementById('lightbox-close'),
    lightboxStage: document.getElementById('lightbox-stage'),
  };

  /* ======================== 北京时间工具 ======================== */
  function getBeijingParts(date = new Date()) {
    try {
      const fmt = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Asia/Shanghai',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      });
      const map = {};
      for (const part of fmt.formatToParts(date)) {
        map[part.type] = part.value;
      }
      return {
        year: map.year,
        month: map.month,
        day: map.day,
        hour: map.hour,
        minute: map.minute,
        dateStr: `${map.year}-${map.month}-${map.day}`,
      };
    } catch {
      const utc8 = new Date(date.getTime() + 8 * 3600 * 1000);
      const y = String(utc8.getUTCFullYear());
      const m = String(utc8.getUTCMonth() + 1).padStart(2, '0');
      const d = String(utc8.getUTCDate()).padStart(2, '0');
      const hh = String(utc8.getUTCHours()).padStart(2, '0');
      const mm = String(utc8.getUTCMinutes()).padStart(2, '0');
      return { year: y, month: m, day: d, hour: hh, minute: mm, dateStr: `${y}-${m}-${d}` };
    }
  }

  function formatDateCN(dateStr) {
    const [y, m, d] = dateStr.split('-');
    return `${y}年${Number(m)}月${Number(d)}日`;
  }

  function updateBeijingClock() {
    const bj = getBeijingParts();
    el.beijingClock.textContent = `北京时间 ${bj.year}年${Number(bj.month)}月${Number(bj.day)}日 ${bj.hour}:${bj.minute}`;
  }

  /* ======================== AES-256-GCM 解密 ======================== */
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function decryptVault(encryptedEnvelope, passphrase) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('当前浏览器环境不支持 Web Crypto（请通过 HTTPS 或 localhost 打开）。');
    }
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(passphrase),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    const salt = b64ToBytes(encryptedEnvelope.salt);
    const iv = b64ToBytes(encryptedEnvelope.iv);
    const ciphertext = b64ToBytes(encryptedEnvelope.ciphertext);
    const iterations = encryptedEnvelope.iterations || 200000;

    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );

    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      ciphertext
    );
    const jsonText = new TextDecoder().decode(plainBuf);
    return JSON.parse(jsonText);
  }

  let cachedEnvelope = null;

  async function fetchEnvelope() {
    if (cachedEnvelope) return cachedEnvelope;
    const res = await fetch('./data/vault.enc.json', { cache: 'no-store' });
    if (!res.ok) {
      throw new Error(`无法加载加密数据包（HTTP ${res.status}）`);
    }
    cachedEnvelope = await res.json();
    return cachedEnvelope;
  }

  async function tryUnlock(passphrase, remember) {
    el.unlockError.hidden = true;
    el.unlockBtn.disabled = true;
    el.unlockBtn.textContent = '正在本地解密...';
    try {
      const envelope = await fetchEnvelope();
      const data = await decryptVault(envelope, passphrase.trim());
      state.vault = data;
      if (remember) {
        try { localStorage.setItem(STORAGE_KEY_PASS, passphrase.trim()); } catch {}
      } else {
        try { localStorage.removeItem(STORAGE_KEY_PASS); } catch {}
      }
      onUnlocked();
      return true;
    } catch (err) {
      el.unlockError.textContent = err && err.message && err.message.includes('Web Crypto')
        ? err.message
        : '口令不正确或数据包解密失败，请核对后重试。';
      el.unlockError.hidden = false;
      return false;
    } finally {
      el.unlockBtn.disabled = false;
      el.unlockBtn.textContent = '解锁翻看';
    }
  }

  function loadSeenCards() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY_SEEN);
      if (raw) {
        const arr = JSON.parse(raw);
        if (Array.isArray(arr)) state.seenIds = new Set(arr);
      }
    } catch {}
  }

  function markCardSeen(cardId) {
    if (!cardId || state.seenIds.has(cardId)) return;
    state.seenIds.add(cardId);
    try {
      localStorage.setItem(STORAGE_KEY_SEEN, JSON.stringify(Array.from(state.seenIds)));
    } catch {}
  }

  /* ======================== 数据查询辅助 ======================== */
  function getSortedBatches() {
    return [...(state.vault.batches || [])].sort((a, b) => b.date.localeCompare(a.date));
  }

  function getSubjectMap() {
    const map = {};
    for (const s of state.vault.config.subjects) map[s.id] = s;
    return map;
  }

  function getBatchByDate(dateStr) {
    return (state.vault.batches || []).find((b) => b.date === dateStr) || null;
  }

  function getAllCardsFlat() {
    const out = [];
    for (const batch of getSortedBatches()) {
      for (const c of batch.cards) {
        out.push({ ...c, batchDate: batch.date });
      }
    }
    return out;
  }

  function formatSource(src) {
    if (!src) return '教材出处待核对';
    const parts = [];
    if (src.book) parts.push(`《${src.book}》`);
    if (src.edition) parts.push(`（${src.edition}）`);
    let head = parts.join('');
    const tail = [];
    if (src.chapter) tail.push(src.chapter);
    if (src.page) tail.push(src.page);
    if (src.supplement) tail.push(src.supplement);
    return tail.length ? `${head} ${tail.join(' · ')}` : head;
  }

  /* ======================== 解锁后初始化 ======================== */
  function onUnlocked() {
    loadSeenCards();
    const batches = getSortedBatches();
    const todayBJ = getBeijingParts().dateStr;
    const todayBatch = batches.find((b) => b.date === todayBJ);
    state.selectedBatchDate = todayBatch ? todayBatch.date : (batches[0] ? batches[0].date : null);

    el.viewLock.hidden = true;
    el.shellMain.hidden = false;

    updateBeijingClock();
    populateLibraryFilters();
    renderTodayView();
    renderLibraryResults();
    renderBatchesView();
  }

  /* ======================== 首页视图渲染 ======================== */
  function renderTodayView() {
    const todayBJ = getBeijingParts().dateStr;
    const batches = getSortedBatches();
    const latestBatch = batches[0] || null;
    const activeBatch = getBatchByDate(state.selectedBatchDate) || latestBatch;

    // 日期真实状态提示：没有当天内容就标明实际最新日期，绝不冒充今日
    if (!activeBatch) {
      el.dateBanner.className = 'status-banner is-stale';
      el.dateBanner.innerHTML = `<strong>今日（${formatDateCN(todayBJ)}）暂无卡片批次</strong>请先通过追加流程导入首批复习卡片。`;
    } else if (activeBatch.date === todayBJ) {
      el.dateBanner.className = 'status-banner is-today';
      el.dateBanner.innerHTML = `<strong>今日批次已更新 · ${formatDateCN(todayBJ)}（北京时间）</strong>当前显示今日新批次，历史批次可在「资料库检索」与「历史批次」中随时回看。`;
    } else if (latestBatch && latestBatch.date !== todayBJ && activeBatch.date === latestBatch.date) {
      el.dateBanner.className = 'status-banner is-stale';
      el.dateBanner.innerHTML = `<strong>今日（${formatDateCN(todayBJ)}）暂无新批次</strong>当前展示实际最新批次：${formatDateCN(latestBatch.date)}（${latestBatch.date}），不冒充今日内容。`;
    } else {
      el.dateBanner.className = 'status-banner is-stale';
      el.dateBanner.innerHTML = `<strong>正在回看历史批次：${formatDateCN(activeBatch.date)}（${activeBatch.date}）</strong>今日为北京时间 ${formatDateCN(todayBJ)}，可在「历史批次」中切回最新批次。`;
    }

    const totalCardsAll = getAllCardsFlat().length;
    const batchCards = activeBatch ? activeBatch.cards : [];
    const seenInBatch = batchCards.filter((c) => state.seenIds.has(c.id)).length;
    const activeSubjectsInBatch = new Set(batchCards.map((c) => c.subjectId)).size;

    el.summaryStrip.innerHTML = `
      <div class="summary-cell">
        <div class="summary-num">${batchCards.length}</div>
        <div class="summary-label">本批卡片（${activeSubjectsInBatch}科）</div>
      </div>
      <div class="summary-cell">
        <div class="summary-num">${seenInBatch} / ${batchCards.length}</div>
        <div class="summary-label">本批已翻看</div>
      </div>
      <div class="summary-cell">
        <div class="summary-num">${totalCardsAll}</div>
        <div class="summary-label">资料库累计（${batches.length}批）</div>
      </div>
    `;

    el.activeBatchTag.textContent = activeBatch ? `批次 ${activeBatch.date}` : '';

    // 渲染 7 科目录
    el.subjectList.innerHTML = '';
    for (const subj of state.vault.config.subjects) {
      const subCards = batchCards
        .filter((c) => c.subjectId === subj.id)
        .sort((a, b) => (a.group - b.group) || (a.orderInGroup - b.orderInGroup));

      const cardEl = document.createElement('div');
      cardEl.className = 'subject-item';

      const spine = document.createElement('div');
      spine.className = 'subject-spine';
      spine.style.backgroundColor = subj.color;

      const body = document.createElement('div');
      body.className = 'subject-body';

      const seenCount = subCards.filter((c) => state.seenIds.has(c.id)).length;
      const topHtml = `
        <div class="subject-top">
          <div>
            <h3 class="subject-name">${escapeHtml(subj.name)}</h3>
            <p class="subject-source">${escapeHtml(subj.primarySource)}</p>
          </div>
          <span class="subject-progress">${subCards.length > 0 ? `已看 ${seenCount}/${subCards.length}` : '缺资料 · 0张'}</span>
        </div>
      `;
      body.innerHTML = topHtml;

      if (subCards.length > 0) {
        const controls = document.createElement('div');
        controls.className = 'subject-controls';

        for (let g = 1; g <= 4; g++) {
          const gCards = subCards.filter((c) => c.group === g);
          if (gCards.length === 0) continue;
          const gSeen = gCards.filter((c) => state.seenIds.has(c.id)).length;
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'group-chip';
          btn.textContent = `第${g}组 (${gSeen}/${gCards.length})`;
          btn.addEventListener('click', () => {
            openSubjectReader(activeBatch.date, subj.id, g, 0);
          });
          controls.appendChild(btn);
        }

        const allBtn = document.createElement('button');
        allBtn.type = 'button';
        allBtn.className = 'group-chip is-open-all';
        allBtn.textContent = `翻看全部${subCards.length}张`;
        allBtn.addEventListener('click', () => {
          openSubjectReader(activeBatch.date, subj.id, 0, 0);
        });
        controls.appendChild(allBtn);

        body.appendChild(controls);
      } else {
        const note = document.createElement('div');
        note.className = 'subject-missing-note';
        note.textContent = subj.status === 'missing_source'
          ? '当前工作区尚未提供该科确认教材与范围，按约定不填充占位卡片；补齐教材后即可按同流程每日追加 20 张。'
          : '本日期批次暂无该科卡片。';
        body.appendChild(note);
      }

      cardEl.appendChild(spine);
      cardEl.appendChild(body);
      el.subjectList.appendChild(cardEl);
    }
  }

  /* ======================== 资料库检索渲染 ======================== */
  function populateLibraryFilters() {
    const batches = getSortedBatches();
    el.filterDate.innerHTML = '<option value="all">全部日期批次</option>';
    for (const b of batches) {
      const opt = document.createElement('option');
      opt.value = b.date;
      opt.textContent = `${b.date}（${b.cards.length}张）`;
      el.filterDate.appendChild(opt);
    }

    el.filterSubject.innerHTML = '<option value="all">全部科目</option>';
    for (const s of state.vault.config.subjects) {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = s.name;
      el.filterSubject.appendChild(opt);
    }
  }

  let currentFilteredCards = [];

  function renderLibraryResults() {
    const kw = (el.searchKeyword.value || '').trim().toLowerCase();
    const dateVal = el.filterDate.value || 'all';
    const subVal = el.filterSubject.value || 'all';
    const subMap = getSubjectMap();

    const allCards = getAllCardsFlat();
    const matched = allCards.filter((c) => {
      if (dateVal !== 'all' && c.batchDate !== dateVal) return false;
      if (subVal !== 'all' && c.subjectId !== subVal) return false;
      if (kw) {
        const hay = [
          c.title,
          c.objective,
          ...(c.points || []),
          c.confusion || '',
          formatSource(c.source),
          subMap[c.subjectId] ? subMap[c.subjectId].name : '',
        ].join(' ').toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });

    currentFilteredCards = matched;
    el.libraryCount.textContent = `找到 ${matched.length} 张卡片（资料库共 ${allCards.length} 张）`;
    el.btnOpenFiltered.hidden = matched.length === 0;

    el.libraryResults.innerHTML = '';
    if (matched.length === 0) {
      el.libraryResults.innerHTML = '<div class="empty-state">没有匹配的复习卡片，请换个关键词或清空筛选条件。</div>';
      return;
    }

    const frag = document.createDocumentFragment();
    matched.forEach((card, idx) => {
      const subj = subMap[card.subjectId] || { name: card.subjectId, color: '#1b4d7e' };
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'lib-card';
      btn.innerHTML = `
        <span class="subject-spine" style="background:${subj.color}"></span>
        <span class="lib-card-body">
          <span class="lib-card-meta">
            <span>${escapeHtml(card.batchDate)}</span>
            <span>${escapeHtml(subj.name)}</span>
            <span>第${card.group}组 · #${card.orderInGroup}</span>
            ${card.figureId ? '<span>含教材图表</span>' : ''}
          </span>
          <h3 class="lib-card-title">${escapeHtml(card.title)}</h3>
          <p class="lib-card-obj">${escapeHtml(card.objective)}</p>
        </span>
      `;
      btn.addEventListener('click', () => {
        openFilteredReader(matched, idx);
      });
      frag.appendChild(btn);
    });
    el.libraryResults.appendChild(frag);
  }

  /* ======================== 历史批次视图渲染 ======================== */
  function renderBatchesView() {
    const batches = getSortedBatches();
    const todayBJ = getBeijingParts().dateStr;
    const subMap = getSubjectMap();
    el.batchesList.innerHTML = '';

    for (const batch of batches) {
      const counts = {};
      for (const c of batch.cards) {
        counts[c.subjectId] = (counts[c.subjectId] || 0) + 1;
      }
      const div = document.createElement('div');
      div.className = 'batch-card';
      const isToday = batch.date === todayBJ;
      const pills = Object.entries(counts)
        .map(([sid, cnt]) => `<span class="batch-sub-pill">${escapeHtml((subMap[sid] && subMap[sid].shortName) || sid)} ${cnt}张</span>`)
        .join('');

      div.innerHTML = `
        <div class="batch-card-head">
          <span class="batch-date-title">${escapeHtml(batch.date)}${isToday ? '（今日）' : ''}</span>
          <span class="section-meta">共 ${batch.cards.length} 张</span>
        </div>
        <div class="batch-tags">${pills}</div>
      `;

      const actionBtn = document.createElement('button');
      actionBtn.type = 'button';
      actionBtn.className = 'btn-secondary';
      actionBtn.textContent = state.selectedBatchDate === batch.date ? '当前正在查看此批次' : '在首页切换至此批次';
      actionBtn.addEventListener('click', () => {
        state.selectedBatchDate = batch.date;
        switchTab('today');
        renderTodayView();
        renderBatchesView();
      });
      div.appendChild(actionBtn);
      el.batchesList.appendChild(div);
    }
  }

  /* ======================== 单卡阅读器 ======================== */
  function openSubjectReader(batchDate, subjectId, groupFilter, startIndex) {
    const batch = getBatchByDate(batchDate);
    if (!batch) return;
    const allSubCards = batch.cards
      .filter((c) => c.subjectId === subjectId)
      .sort((a, b) => (a.group - b.group) || (a.orderInGroup - b.orderInGroup))
      .map((c) => ({ ...c, batchDate }));

    state.deckMode = 'subject';
    state.deckSubjectId = subjectId;
    state.deckBatchDate = batchDate;
    state.deckGroupFilter = groupFilter;
    state.subjectAllCards = allSubCards;
    state.deckCards = groupFilter === 0 ? allSubCards : allSubCards.filter((c) => c.group === groupFilter);
    state.deckIndex = Math.max(0, Math.min(startIndex, state.deckCards.length - 1));
    showReader();
  }

  function openFilteredReader(cards, startIndex) {
    state.deckMode = 'library';
    state.deckSubjectId = null;
    state.deckBatchDate = null;
    state.deckGroupFilter = 0;
    state.subjectAllCards = [];
    state.deckCards = cards;
    state.deckIndex = Math.max(0, Math.min(startIndex, cards.length - 1));
    showReader();
  }

  function showReader() {
    state.readerOpen = true;
    el.topbarHome.hidden = true;
    el.viewToday.hidden = true;
    el.viewLibrary.hidden = true;
    el.viewBatches.hidden = true;
    el.viewReader.hidden = false;
    window.scrollTo({ top: 0, behavior: 'instant' });
    renderReaderGroupBar();
    renderCurrentCard();
  }

  function closeReader() {
    state.readerOpen = false;
    el.viewReader.hidden = true;
    el.topbarHome.hidden = false;
    switchTab(state.activeTab);
    renderTodayView(); // 刷新已翻看进度
  }

  function renderReaderGroupBar() {
    if (state.deckMode !== 'subject') {
      el.readerGroupBar.hidden = true;
      return;
    }
    el.readerGroupBar.hidden = false;
    el.readerGroupBar.innerHTML = '';
    for (let g = 1; g <= 4; g++) {
      const btn = document.createElement('button');
      btn.type = 'button';
      const isCurrentGroup =
        state.deckGroupFilter === g ||
        (state.deckGroupFilter === 0 && state.deckCards[state.deckIndex] && state.deckCards[state.deckIndex].group === g);
      btn.className = 'reader-group-btn' + (isCurrentGroup ? ' is-active' : '');
      btn.textContent = `第${g}组`;
      btn.addEventListener('click', () => {
        if (state.deckGroupFilter === 0) {
          const targetIdx = state.deckCards.findIndex((c) => c.group === g);
          if (targetIdx >= 0) {
            state.deckIndex = targetIdx;
            renderCurrentCard();
          }
        } else {
          state.deckGroupFilter = g;
          state.deckCards = state.subjectAllCards.filter((c) => c.group === g);
          state.deckIndex = 0;
          renderCurrentCard();
        }
      });
      el.readerGroupBar.appendChild(btn);
    }
  }

  function renderPointHtml(pointText) {
    // 识别开头的“典型表现：”“概念：”等短小标题并加粗
    const m = pointText.match(/^([^：:]{2,10}[：:])(.*)$/);
    if (m) {
      return `<span class="point-lead">${escapeHtml(m[1])}</span>${escapeHtml(m[2])}`;
    }
    return escapeHtml(pointText);
  }

  function renderCurrentCard() {
    const total = state.deckCards.length;
    if (total === 0) return;
    const card = state.deckCards[state.deckIndex];
    const subMap = getSubjectMap();
    const subj = subMap[card.subjectId] || { name: card.subjectId, kind: 'clinical', color: '#1b4d7e' };

    markCardSeen(card.id);

    // 顶栏与进度
    el.readerSubject.textContent = subj.name;
    const groupTitle = card.groupTitle ? ` · ${card.groupTitle}` : '';
    el.readerSubmeta.textContent = state.deckMode === 'subject'
      ? `第${card.group}组${groupTitle}`
      : `资料库检索结果 · 第${card.group}组`;
    el.readerCounter.textContent = `${state.deckIndex + 1} / ${total}`;
    el.readerProgressFill.style.width = `${((state.deckIndex + 1) / total) * 100}%`;
    el.readerProgressFill.style.backgroundColor = subj.color;

    if (state.deckMode === 'subject') {
      renderReaderGroupBar();
    }

    // 卡片主题色上边线
    el.cardSheet.style.borderTopColor = subj.color;
    el.cardBadgeGroup.textContent = `第${card.group}组 · 第${card.orderInGroup}张`;
    el.cardBadgeDate.textContent = `批次 ${card.batchDate}`;
    el.cardTitle.textContent = card.title;
    el.cardObjective.textContent = `知识目标：${card.objective}`;

    // 要点列表（3-5条）
    el.cardPoints.innerHTML = '';
    (card.points || []).forEach((pt, i) => {
      const li = document.createElement('li');
      li.className = 'card-point-item';
      li.innerHTML = `
        <span class="point-index">${i + 1}</span>
        <span class="point-text">${renderPointHtml(pt)}</span>
      `;
      el.cardPoints.appendChild(li);
    });

    // 教材原图
    const fig = card.figureId && state.vault.figures ? state.vault.figures[card.figureId] : null;
    if (fig && fig.dataUri) {
      el.cardFigureBox.hidden = false;
      el.cardFigureImg.src = fig.dataUri;
      el.cardFigureImg.alt = fig.caption || card.title;
      el.cardFigureCaption.textContent = `${fig.caption}${fig.sourceNote ? `（${fig.sourceNote}）` : ''}`;
    } else {
      el.cardFigureBox.hidden = true;
      el.cardFigureImg.removeAttribute('src');
    }

    // 易混点 / 易错点
    el.cardConfusionLabel.textContent = subj.kind === 'hygiene' ? '易错点' : '易混点';
    el.cardConfusionText.textContent = card.confusion || '';

    // 核对出处
    el.cardSourceText.textContent = formatSource(card.source);

    // 翻页按钮状态
    el.btnPrev.disabled = state.deckIndex <= 0;
    el.btnNext.disabled = state.deckIndex >= total - 1;
    el.readerPosDetail.textContent = state.deckIndex === total - 1
      ? '本组已到最后一张'
      : `第 ${state.deckIndex + 1} / ${total} 张 · 可左右滑`;

    el.cardSheet.style.transform = 'translateX(0)';
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  function stepCard(delta) {
    const next = state.deckIndex + delta;
    if (next < 0 || next >= state.deckCards.length) return;
    state.deckIndex = next;
    renderCurrentCard();
  }

  /* ======================== 导航与交互绑定 ======================== */
  function switchTab(tabName) {
    state.activeTab = tabName;
    el.modeTabs.forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.tab === tabName);
    });
    el.viewToday.hidden = tabName !== 'today';
    el.viewLibrary.hidden = tabName !== 'library';
    el.viewBatches.hidden = tabName !== 'batches';
  }

  function openLightbox() {
    if (!el.cardFigureImg.src) return;
    el.lightboxImg.src = el.cardFigureImg.src;
    el.lightboxImg.alt = el.cardFigureImg.alt;
    el.lightboxCaption.textContent = el.cardFigureCaption.textContent;
    el.lightbox.hidden = false;
  }

  function closeLightbox() {
    el.lightbox.hidden = true;
    el.lightboxImg.removeAttribute('src');
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function bindEvents() {
    el.unlockForm.addEventListener('submit', (e) => {
      e.preventDefault();
      tryUnlock(el.passInput.value, el.rememberCheck.checked);
    });

    el.btnLock.addEventListener('click', () => {
      try { localStorage.removeItem(STORAGE_KEY_PASS); } catch {}
      state.vault = null;
      state.readerOpen = false;
      el.shellMain.hidden = true;
      el.viewReader.hidden = true;
      el.viewLock.hidden = false;
      el.passInput.value = '';
      el.passInput.focus();
    });

    el.modeTabs.forEach((btn) => {
      btn.addEventListener('click', () => {
        switchTab(btn.dataset.tab);
      });
    });

    el.searchKeyword.addEventListener('input', renderLibraryResults);
    el.filterDate.addEventListener('change', renderLibraryResults);
    el.filterSubject.addEventListener('change', renderLibraryResults);
    el.btnOpenFiltered.addEventListener('click', () => {
      if (currentFilteredCards.length > 0) openFilteredReader(currentFilteredCards, 0);
    });

    el.btnBackDir.addEventListener('click', closeReader);
    el.btnPrev.addEventListener('click', () => stepCard(-1));
    el.btnNext.addEventListener('click', () => stepCard(1));

    // 触屏左右滑动切卡
    el.cardStage.addEventListener('touchstart', (e) => {
      if (!state.readerOpen || e.touches.length !== 1) return;
      state.touchStartX = e.touches[0].clientX;
      state.touchStartY = e.touches[0].clientY;
      state.touchDeltaX = 0;
      state.isHorizontalSwipe = false;
      el.cardSheet.style.transition = 'none';
    }, { passive: true });

    el.cardStage.addEventListener('touchmove', (e) => {
      if (!state.readerOpen || e.touches.length !== 1) return;
      const dx = e.touches[0].clientX - state.touchStartX;
      const dy = e.touches[0].clientY - state.touchStartY;
      if (!state.isHorizontalSwipe && Math.abs(dx) > 14 && Math.abs(dx) > Math.abs(dy) * 1.25) {
        state.isHorizontalSwipe = true;
      }
      if (state.isHorizontalSwipe) {
        state.touchDeltaX = dx;
        const damped = Math.max(-110, Math.min(110, dx * 0.48));
        el.cardSheet.style.transform = `translateX(${damped}px)`;
      }
    }, { passive: true });

    el.cardStage.addEventListener('touchend', () => {
      if (!state.readerOpen) return;
      el.cardSheet.style.transition = '';
      if (state.isHorizontalSwipe && Math.abs(state.touchDeltaX) >= 48) {
        if (state.touchDeltaX < 0) stepCard(1);
        else stepCard(-1);
      } else {
        el.cardSheet.style.transform = 'translateX(0)';
      }
      state.isHorizontalSwipe = false;
      state.touchDeltaX = 0;
    }, { passive: true });

    // 桌面键盘快捷键
    document.addEventListener('keydown', (e) => {
      if (!el.lightbox.hidden) {
        if (e.key === 'Escape') closeLightbox();
        return;
      }
      if (!state.readerOpen) return;
      if (e.key === 'ArrowLeft') {
        e.preventDefault();
        stepCard(-1);
      } else if (e.key === 'ArrowRight') {
        e.preventDefault();
        stepCard(1);
      } else if (e.key === 'Escape') {
        closeReader();
      }
    });

    // 原图放大
    el.cardFigureTrigger.addEventListener('click', openLightbox);
    el.lightboxClose.addEventListener('click', closeLightbox);
    el.lightboxStage.addEventListener('click', (e) => {
      if (e.target === el.lightboxStage) closeLightbox();
    });
  }

  async function boot() {
    bindEvents();
    setInterval(() => {
      if (state.vault) updateBeijingClock();
    }, 30000);

    // 1. 支持私有书签链接 #k=口令（fragment 不会发送到服务器），解锁后自动清理地址栏
    const hash = window.location.hash || '';
    const match = hash.match(/(?:^#|&)k=([^&]+)/);
    if (match) {
      const hashPass = decodeURIComponent(match[1]);
      try {
        history.replaceState(null, '', window.location.pathname + window.location.search);
      } catch {}
      const ok = await tryUnlock(hashPass, true);
      if (ok) return;
    }

    // 2. 尝试读取本设备已记住的口令
    let savedPass = '';
    try { savedPass = localStorage.getItem(STORAGE_KEY_PASS) || ''; } catch {}
    if (savedPass) {
      const ok = await tryUnlock(savedPass, true);
      if (ok) return;
    }
  }

  boot();
})();
