(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const data = JSON.parse($("model").textContent);
  const primaryCount=data.metrics.length;
  data.metrics.push(...(data.supplementary||[]));
  const state = {lang: location.hash.startsWith("#en-")?"en":"ru", theme: matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light",
    arch: "arm64", risk: "", level: "", os: "", target: "", status: "", study: "", query: "",
    group: "", metricOS: "", metricCPU: "", metricVersion: "", measure: "", files: "",
    compare: "selection", missed:true, benchPage: 0, testPage: 0, ids:[],
    pairOS:"", pairArch:"", pairGroup:"", pairChange:"slower", pairPage:0, diagram:0, policy:0};
  const t = (ru, en) => state.lang === "ru" ? ru : en;
  const text = obj => typeof obj === "string" ? obj : obj[state.lang];
  const node = (tag, content, cls) => {
    const item = document.createElement(tag);
    if (content !== undefined) item.textContent = content;
    if (cls) item.className = cls;
    return item;
  };
  const set = (id, value) => { $(id).textContent = value; };
  const number = (v, precision = 2) => {
    if(v==null) return "—";
    const magnitude=Math.abs(v);
    if(magnitude>0 && magnitude<1e-6)
      return new Intl.NumberFormat(state.lang,{notation:"scientific",maximumFractionDigits:2}).format(v);
    const digits=magnitude>0 && magnitude<.01 ? Math.max(precision,5,1-Math.floor(Math.log10(magnitude))) : precision;
    return new Intl.NumberFormat(state.lang,{maximumFractionDigits:digits}).format(v);
  };
  const pairPrecision=(a,b)=>{
    if(a===b) return 3;
    for (const precision of [3,6,9,12]) if(number(a,precision)!==number(b,precision))return precision;
    return 15;
  };
  const phrase = (n,ru,en) => {
    const form=new Intl.PluralRules(state.lang).select(n);
    const forms=t(ru,en);
    return number(n)+" "+(forms[form]||forms.other);
  };
  const filesCount=n=>phrase(n,{one:"файл",few:"файла",other:"файлов"},{one:"file",other:"files"});
  const quantity=(n,unit,precision=3)=>unit==="packets"?
    phrase(n,{one:"пакет",few:"пакета",other:"пакетов"},{one:"packet",other:"packets"}):
    number(n,precision)+" "+unitName(unit);
  const icons = {
    toc:"M4 6H5M9 6H20M4 12H5M9 12H20M4 18H5M9 18H20",
    dataflow: "M4 5H10V10H4ZM14 14H20V19H14ZM10 7.5H17V11M14 16.5H7V13M14 9L17 12L20 9M4 15L7 12L10 15",
    overview: "M3 19V5M3 19H21M6 14L10 9L14 12L20 5",
    security: "M12 3L20 6V12Q19 18 12 21Q5 18 4 12V6ZM8.5 12L11 14.5L16 9.5",
    compatibility: "M3 5H21V17H3ZM12 17V21M8 21H16M6 14H18",
    checks: "M3 6L5 8L9 4M12 6H21M3 13L5 15L9 11M12 13H21M4 20H8M12 20H21",
    performance: "M3 12H7L10 4L14 20L17 12H21",
    distribution: "M4 7L12 3L20 7V17L12 21L4 17ZM4 7L12 11L20 7M12 11V21M8 5L16 9",
    right: "M9 5L16 12L9 19", left: "M15 5L8 12L15 19",
    dark: "M20 15.5A9 9 0 0 1 8.5 4A8.8 8.8 0 1 0 20 15.5Z",
    light: "M16.5 12A4.5 4.5 0 1 1 7.5 12A4.5 4.5 0 1 1 16.5 12ZM12 2V4M12 20V22M2 12H4M20 12H22M5 5L6.5 6.5M17.5 17.5L19 19M5 19L6.5 17.5M17.5 6.5L19 5",
    print: "M6 8V3H18V8M6 17H3V8H21V17H18M6 14H18V21H6ZM17 11H18",
    ok: "M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12ZM8 12L11 15L16 9",
    warn: "M12 3L22 20H2ZM12 9V13M12 16V16.2",
    bad: "M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12ZM9 9L15 15M9 15L15 9",
    note: "M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12ZM12 11V16M12 8V8.2",
    neutral: "M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12ZM8 12H16"
  };
  function icon(key) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const path = document.createElementNS(svg.namespaceURI, "path");
    for (const [k,v] of Object.entries({viewBox:"0 0 24 24", fill:"none", stroke:"currentColor",
      "stroke-width":"1.85", "stroke-linecap":"round", "stroke-linejoin":"round", "aria-hidden":"true"})) svg.setAttribute(k, v);
    path.setAttribute("d", icons[key]); svg.append(path);
    return svg;
  }
  const groups = {
    servers:["Список серверов","Server list"], traffic:["Трафик","Traffic"], history:["История SQLite","SQLite history"],
    startup:["Запуск","Startup"], idle:["Фоновая работа","Idle"], echo:["Эхо TCP и UDP","TCP and UDP echo"],
    tcp:["Передача TCP","TCP transfer"], udp:["Датаграммы UDP","UDP datagrams"], limit:["Лимит скорости","Rate limit"],
    quota:["Квота","Quota"], relay:["Эхо и пересылка вместе","Echo and relay combined"],
    worker:["Только ретранслятор","Relay process only"], standby:["Простой служб","Service idle"],
    xhttp:["XHTTP и Xray","XHTTP and Xray"],"udp-tail":["Ожидание UDP до 15 с","UDP replies up to 15 s"],
    "udp-delivery":["UDP: проверка доставки","UDP delivery checks"],
    toolkit:["Прототипы GTK и Qt","GTK and Qt prototypes"],debit:["Запись расхода в SQLite","SQLite quota debit"]
  };
  const metricNames = {
    selection:["Выбор","Selection"], parse:["Разбор","Parsing"], main_gap:["Пауза MainActor","MainActor gap"],
    names:["Подписи","Labels"], search:["Поиск","Search"], index:["Построение индекса","Indexing"],
    indexed_search:["Поиск по индексу","Indexed search"], commit:["Сохранение","Save"], preview:["Предпросмотр","Preview"],
    pick:["Выбор GTK","GTK selection"], apply:["Применение GTK","GTK apply"], refresh:["Обновление GTK","GTK refresh"],
    update:["Обновление","Update"], publish:["Передача данных интерфейсу","Publish to UI"], layout:["Компоновка","Layout"],
    late:["Опоздание","Delay"], fresh:["Первое чтение","First read"], repeated:["Повторное чтение","Repeated read"],
    throughput:["Скорость","Throughput"], deviation:["Отклонение","Deviation"], elapsed:["Длительность","Elapsed"],
    cpu:["CPU, одно ядро","CPU, one core"], pss:["PSS","PSS"], rss:["RSS","RSS"], footprint:["Физическая память","Memory footprint"],
    interrupt_wakeups:["Пробуждения от прерываний","Interrupt wakeups"], sched_wakeups:["Пробуждения планировщика","Scheduler wakeups"],
    rtt:["Время ответа","Round trip"], loss:["Доля без ответа к сроку","Missing by cutoff, share"],
    lost:["Без ответа к сроку","Missing by cutoff"], sent:["Отправлено","Sent"],
    cpu_per_gib:["CPU на ГиБ","CPU per GiB"], estimated_power:["Мощность по оценке ОС","OS power estimate"],
    ready:["Запуск","Startup"], charged:["Списано","Debited"], quota_B:["Лимит","Limit"], used_B:["Расход","Used"],
    rx_B:["Принято","Received"], tx_B:["Отдано","Sent"],
    before:["До ограничения","Before limiting"], after:["После истечения","After expiry"],
    voluntary_ctxt_switches:["Добровольные переключения","Voluntary context switches"],
    nonvoluntary_ctxt_switches:["Вытеснения потока","Involuntary context switches"],
    duplicates:["Дубликаты","Duplicates"], max_send_lag:["Максимальное опоздание","Max send delay"],
    send_lag:["Опоздание отправки","Send delay"],overrun:["Выход за время отправки","Send window overrun"],
    late_packets:["Отправлено после срока","Sent past deadline"],
    by_1s:["Ответы к первому сроку","Replies by first cutoff"], later:["Поздние ответы","Late replies"],
    unanswered:["Без ответа через 15 с","Unanswered after 15 s"],cpu_seconds:["Время CPU","CPU time"],
    not_at_gateway:["Не дошли до шлюза","Unseen at gateway"],gateway_send_failed:["Шлюз не отправил ответ","Gateway send failed"],
    after_gateway:["Ответ шлюза не получен","Sent by gateway, missing at client"],
    closed:["Закрытые управляющие соединения","Closed control connections"],
    probe_unanswered:["Нет ответа на новую пробу","Unanswered follow-up probes"],
    first_draw:["До первого вызова отрисовки","Time to first draw call"],debit_duration:["Время списания","Debit duration"],
    callback:["Вызов обработчика","Selection callback"],graph_draw:["До начала отрисовки","Time to graph draw"],
    process_hwm:["Пик RSS с запуска","Peak RSS since startup"]
  };
  const groupName = value => groups[value] ? t(...groups[value]) : value;
  const unitName = value => ({ms:t("мс","ms"),"MiB/s":t("МиБ/с","MiB/s"),"Mbit/s":t("Мбит/с","Mbit/s"),
    MiB:t("МиБ","MiB"),"1/s":t("1/с","1/s"),"s/GiB":t("с/ГиБ","s/GiB"),KiB:t("КиБ","KiB"),
    mJ:t("мДж","mJ"),B:t("Б","B"),mW:t("мВт","mW"),"µs":t("мкс","µs"),s:t("с","s"),
    packets:t("пакетов","packets"),sockets:t("сокетов","sockets"),wakes:t("пробуждений","wakes")})[value]||value;
  function metricName(value) {
    if(metricNames[value]) return t(...metricNames[value]);
    if(value.includes("/")) return value.split("/").map(v=>({
      month:t("30 дней","30 days"),day:t("сутки","day"),union:t("все","all"),one:t("один","single"),
      first:t("первый запрос","first query"),repeat:t("повтор","repeat"),concurrent:t("с записью","with writer"),writer:t("запись","write"),
      alone:t("отдельно","alone")})[v]||v).join(" · ");
    const [stage,field]=value.split("_");
    if(stage==="bulk" || stage==="latency") {
      const label=({energy:t("энергия","energy"),cpu:"CPU",rss:"RSS",footprint:t("память","footprint"),
        interrupt:t("пробуждения от прерываний","interrupt wakeups"),pkg:t("пробуждения пакета CPU","CPU package wakeups")})[field];
      return (stage==="bulk"?t("Передача","Bulk"):t("Запросы","Requests"))+": "+label;
    }
    return value;
  }
  function caseName(row) {
    const parts=row.case.split("/"),label={flow:"Flow","flow-monitor":t("Flow со сбором","Flow monitoring"),
      direct:t("Напрямую","Direct"),relay:t("Пересылка","Relay"),"sing-box":"sing-box",xray:"Xray"};
    if(row.group==="toolkit")return [parts[0]==="qt"?"Qt 6":"GTK 4",parts[1]==="x11"?"X11":"Wayland",`${+parts[2]*100}%`].join(" · ");
    if(row.group==="debit")return ({previous:t("Штатный WAL","Original WAL"),
      "previous-strict":t("Эксперимент: DELETE + EXTRA","Experiment: DELETE + EXTRA"),
      current:t("Штатный DELETE + EXTRA","Default DELETE + EXTRA")})[row.case];
    if(row.group==="udp-tail"||row.group==="udp-delivery")return [label[parts[0]],"64",parts[1]+t(" пакетов/с"," packets/s")].join(" · ");
    if(row.group==="tcp"){
      const [m,dir,count,pace]=parts;
      return [label[m],dir==="rx"?t("приём","RX"):t("отдача","TX"),count,pace==="0"?t("без лимита","unpaced"):pace+" "+t("Мбит/с","Mbit/s")].join(" · ");
    }
    if(row.group==="echo"||row.group==="udp"||row.group==="xhttp")
      return [label[parts[0]],parts[1]==="udp"?"UDP":parts[1]].join(" · ");
    if(row.group==="idle")return [parts[0]==="offline"?t("Без VPN","Offline"):t("Прокси","Proxy"),
      ({none:t("без окна","no UI"),panel:t("панель","panel"),window:t("окно","window")})[parts[1]],
      parts[2]==="on"?t("сбор вкл.","monitor on"):t("сбор выкл.","monitor off")].join(" · ");
    if(row.group==="worker" || row.group==="relay")
      return [label[parts[0]],parts[1].toUpperCase(),parts[2],parts[3]==="quota"?t("квота","quota"):t("без квоты","no quota")].join(" · ");
    if(row.group==="history" && row.platform==="Linux")return number(+row.case)+t(" строк интерфейсов"," interface rows");
    if(row.group==="servers")return number(+row.case)+t(" серверов"," servers");
    if(row.group==="startup" && row.case==="flowd")return t("Служба flowd","flowd service");
    return ({"15m":t("15 минут","15 min"),"24h":t("сутки","24 h"),"7d":t("7 дней","7 days"),
      "30d":t("30 дней","30 days"),"30d_app":t("30 дней, приложение","30 days, app"),
      download:t("Приём","Download"),upload:t("Отдача","Upload"),closed:t("Без окна","No window"),
      panel:t("Панель","Panel"),window:t("Окно","Window"),history_live:t("Вкладка «Сейчас»","Now tab"),
      service:t("Служба ограничений","Limit service")})[row.case]||row.case;
  }
  function statusName(value) {
    const names = {pass:"Пройдено", fail:"Ошибка", skipped:"Пропущено", not_run:"Не запускали", partial:"Частично",
      fixed:"Исправлено", open:"Открыто", documented:"Описано", Verified:"Проверено", "Container tested":"В контейнере",
      Emulated:"Эмуляция", Partial:"Частично", Experimental:"Экспериментально", "Not tested":"Не проверено",
      Unsupported:"Не поддерживается", High:"Высокий", Medium:"Средний", Low:"Низкий", Critical:"Критический",
      Informational:"Справочно"};
    return t(names[value] || value, value === "not_run" ? "Not run" : value.charAt(0).toUpperCase()+value.slice(1));
  }
  function badge(status) {
    const cls = ({pass:"ok",fixed:"ok",Verified:"ok",fail:"bad",open:"bad",partial:"warn",Experimental:"warn",
      Partial:"warn",skipped:"neutral",not_run:"neutral","Not tested":"neutral",Unsupported:"neutral"})[status] || "note";
    const span = node("span", undefined, "status " + cls);
    span.append(icon(cls),statusName(status));return span;
  }
  function link(label, href) {
    const a = node("a", label);
    if (/^#[a-zA-Z0-9._-]+$/.test(href)) {
      a.href = "#" + encodeURIComponent(href.slice(1));
    } else if (/^\.\/(?:(?:raw|supporting|inventories)\/)?[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(href)) {
      a.href = "./" + href.slice(2).split("/").map(encodeURIComponent).join("/");
    } else {
      throw new Error("Invalid local report reference");
    }
    return a;
  }
  function list(id, rows) {
    $(id).replaceChildren(...rows.map(item => node("li", text(item))));
    $(id).hidden = !rows.length;
  }
  function line(label, value) {
    const row = node("div", undefined, "line");row.append(node("span",label),node("span",value));return row;
  }
  function detail(id, title, sub, status) {
    const item = node("details");
    item.id = "entry-" + id;
    const caption = node("summary"), labels = node("span"), chevron = icon("right");
    caption.id="label-"+id;
    chevron.classList.add("arrow");
    labels.append(node("strong",title), node("small",sub));
    caption.append(chevron, labels, badge(status));
    const body = node("div", undefined, "body");
    item.append(caption, body);
    return [item, body];
  }
  const options = (rows, key, label = x => x) =>
    [...new Set(rows.map(r => r[key]))].map(k => [k, label(k)]);
  function select(key, title, entries, changed) {
    const label = node("label",title), input = node("select");
    input.id = "filter-" + key;
    input.add(new Option(t("Все","All"),""));
    for (const [k,v] of entries) input.add(new Option(v,k));
    input.value = state[key];
    input.onchange = () => {state[key] = input.value; changed();};
    label.append(input);return label;
  }
  function empty(id, reset) {
    const container = node("div", undefined, "empty");
    container.append(node("p",t("По этим условиям ничего нет.","No matching records.")));
    if (reset) {
      const b = node("button",t("Сбросить фильтры","Reset filters"));b.onclick = reset;container.append(b);
    }
    $(id).replaceChildren(container);
  }
  function pages(id, key, count, size, render, anchor) {
    const last = Math.max(0, Math.ceil(count / size) - 1);
    const row = node("div", undefined, "pager");
    row.append(...[-1,0,1].map(step => {
      if (!step) return node("span",`${state[key]+1} / ${last+1}`);
      const b = node("button"); b.append(icon(step === 1 ? "right":"left"));
      b.setAttribute("aria-label",step === 1 ? t("Следующая страница","Next page") : t("Предыдущая страница","Previous page"));
      b.disabled = step < 0 ? !state[key] : state[key] === last;
      b.onclick = () => {
        state[key] += step; render();
        const note = $(anchor);note.tabIndex = -1;note.focus({preventScroll:true});note.scrollIntoView({block:"start"});
      };
      return b;
    }));
    $(id).replaceChildren(row); $(id).hidden = !last;
    const begin = state[key] * size;
    set(anchor, count ? `${begin+1}–${Math.min(count,begin+size)} ${t("из","of")} ${number(count)}` : "0");
    return begin;
  }
  function overview() {
    const rows = data.compatibility.filter(v => v.overview);
    $("coverage").replaceChildren(...rows.map(v => {
      const e = node("div",undefined,"scopeRow");
      const a=link(text(v.title),"#label-platform-"+v.id);
      a.onclick=()=>{$("entry-platform-"+v.id).open=true;};
      e.append(a,badge(v.status),node("small",text(v.note)));return e;
    }));
    $("coverage").hidden = !rows.length;
    list("changes",data.changes);
    list("limits",data.limitations);
    $("changed").hidden = !data.changes.length;
    $("limitsTitle").hidden = !data.limitations.length;
    drawChart();
  }
  function drawChart() {
    $("spotlight").hidden = !data.metrics.length;
    if ($("spotlight").hidden) return;
    const choices=[
      ["selection",t("macOS: выбор сервера","macOS: server selection")],
      ["history",t("macOS: чтение истории","macOS: history read")],
      ["quota-tcp",t("macOS: TCP с квотой","macOS: TCP with quota")],
      ["quota-udp",t("macOS: UDP с квотой","macOS: UDP with quota")],
      ["rx",t("Linux: приём по TCP","Linux: TCP download")],
      ["tx",t("Linux: отдача по TCP","Linux: TCP upload")],
      ["udp",t("Linux: задержка UDP","Linux: UDP latency")]
    ];
    if(data.supplementary?.some(v=>v.group==="xhttp"))
      choices.push(["xhttp",t("Linux: XHTTP и Xray","Linux: XHTTP and Xray")]);
    const pick=$("comparison");
    pick.replaceChildren(...choices.map(([key,label])=>new Option(label,key)));
    pick.value=state.compare;
    pick.setAttribute("aria-label",t("Выберите сравнение","Choose comparison"));
    pick.onchange=()=>{state.compare=pick.value; drawChart();};
    const quota=state.compare.startsWith("quota-"), hist=state.compare==="history", udp=state.compare==="udp";
    const mac=quota||hist||state.compare==="selection";
    const os=mac?"macOS":"Linux";
    const xhttp=state.compare==="xhttp";
    const group=xhttp?"xhttp":quota?"relay":mac?(hist?"history":"servers"):(udp?"udp":"tcp");
    const metric=quota?"throughput":mac?(hist?"fresh":"selection"):(udp?"rtt":"throughput");
    const unit=quota||xhttp?unitName("MiB/s"):mac||udp?unitName("ms"):t("Гбит/с","Gbit/s");
    const labels=mac?["Flow "+data.baselines.macOS,"Flow "+data.versions.version]:[xhttp?"Xray":"sing-box","Flow "+data.versions.linux];
    const sizes=mac&&!quota?(hist?["24h","7d","30d"]:["100","1000","4096"]):["1","8","64"];
    const field=udp?"p95":"p50", factor=mac||udp||xhttp?1:.001;
    const rows=data.metrics.filter(r=>r.platform===os && r.arch===state.arch && r.group===group && r.metric===metric);
    const lookup=(size,i)=>rows.find(r=>{
      if(mac) return r.case===(quota?`relay/${state.compare.slice(6)}/${size}/quota`:size)
        && r.version===(i?data.versions.version:data.baselines.macOS);
      const mode=i?"flow":xhttp?"xray":"sing-box";
      const key=udp||xhttp?`${mode}/${size}`:`${mode}/${state.compare}/${size}/0`;
      return r.version===data.versions.linux && r.case===key;
    });
    const pairs=sizes.map(size=>[lookup(size,0),lookup(size,1)]);
    $("cpu").setAttribute("aria-label",t("Архитектура","Architecture"));
    $("cpu").replaceChildren(...["arm64","x86_64"].map(arch => {
      const b = node("button",arch === "arm64" ? (mac?"Apple Silicon":"ARM64") : (mac?"Rosetta":"x86_64 · QEMU"));
      b.setAttribute("aria-pressed",String(state.arch===arch));
      b.onclick = () => {state.arch=arch;drawChart();$("cpu").children[arch==="arm64"?0:1].focus({preventScroll:true});};
      return b;
    }));
    set("chartChoice",`${pick.selectedOptions[0].textContent} · ${$("cpu").querySelector('[aria-pressed=true]').textContent}`);
    const max=Math.max(...pairs.flat().map(r=>r?.[field]||0),.001);
    const min=Math.min(...pairs.flat().map(r=>r?.[field]??Infinity));
    const logAxis=udp&&min>0&&max/min>100;
    const low=logAxis?Math.floor(Math.log10(min)):0, high=logAxis?Math.ceil(Math.log10(max)):0;
    set("chartTitle",mac?t("Сравнение версий","Version comparison"):t("Прокси и отдельный движок","Proxy and standalone engine"));
    const context=xhttp?t("Медиана скорости TCP при 1, 8 и 64 соединениях. Отдельная серия VLESS/XHTTP без TLS. В состав Flow здесь входят flowd, sing-box и Xray.",
      "Median TCP throughput at 1, 8 and 64 connections. Separate VLESS/XHTTP run without TLS. Flow includes flowd, sing-box and Xray here."):
      quota?t("Медиана скорости при 1, 8 и 64 потоках. Выше лучше. Локальное эхо со списанием до передачи. Версии используют разные журналы SQLite.",
      "Median throughput at 1, 8 and 64 streams. Higher is better. Local echo with debits before forwarding. SQLite journal modes differ."):
      mac?(hist?t("Медиана чтения за период. Новое соединение SQLite, системный кеш сохранён.",
      "Median read by period. New SQLite connection with the system cache retained."):
      t("Медиана времени выбора по размеру списка. Чем короче полоса, тем быстрее выбор.",
        "Median selection time by list size. Shorter bars mean faster selection.")):
      (udp?t("p95 времени ответа по числу соединений. Ниже лучше. Мониторинг выключен.",
        "Round-trip p95 by connection count. Lower is better. Monitoring off."):
        t("Медиана для 1, 8 и 64 соединений без лимита. Выше лучше. Мониторинг выключен.",
          "Median over 1, 8 and 64 uncapped connections. Higher is better. Monitoring off."));
    const counts=[...new Set(pairs.flat().map(p=>p?.n).filter(n=>n!=null))];
    const missed=pairs.flat().reduce((s,r)=>s+(r?.missing||0),0);
    set("chartNote",context+(counts.length===1?` n\u00a0=\u00a0${number(counts[0])}.`:"")+
      (logAxis?t(" На шкале точек каждое деление увеличивает время в 10 раз.",
        " The dots use a logarithmic scale. Each step represents ten times the latency."):"")+
      (udp && missed?t(` В этих сериях к сроку не пришло ответов: ${number(missed)}. p95 учитывает только полученные ответы.`,
        ` Missing at cutoff across these series: ${number(missed)}. The p95 includes received replies only.`):"")+
      (!mac?t(" Локальные соединения, без внешней сети."," Loopback only, no WAN."):"")+
      (state.arch==="x86_64"?t(" Трансляция x86_64 на ARM64."," x86_64 translated on ARM64."):""));
    const chart = $("chart");chart.replaceChildren();
    if(logAxis){
      const axis=node("div",undefined,"logAxis"),scale=node("div");
      for(let exponent=low;exponent<=high;exponent++){
        scale.append(node("span",number(10**exponent,4)));
      }
      axis.append(node("small",unit),scale);chart.append(axis);
    }
    for (const [index,size] of sizes.entries()) {
      const row = node("div",undefined,"plot");
      row.append(node("b",hist?t(["24 ч","7 дн.","30 дн."][index],size):number(+size)));
      for (const [i,point] of pairs[index].entries()) {
        const value=point?.[field];
        const track=node("span",undefined,i?"track":"track before");
        const bar=node("i");
        if(logAxis){
          track.classList.add("dots");
          track.style.setProperty("--step",`${100/(high-low)}%`);
          if(value!=null)bar.style.setProperty("--position",`${100*(Math.log10(value)-low)/(high-low)}%`);
        }else bar.style.setProperty("--length",`${(value || 0)/max*100}%`);
        if(value!=null)track.append(bar);
        const label = node("strong",value==null?"—":number(value*factor,3)+" "+unit);
        label.prepend(node("span",labels[i]+": ","sr"));
        row.append(track,label);
      }
      chart.append(row);
    }
    const legend = node("div",undefined,"legend");
    const a = link(t("Показать выборки","View samples"),"#linked");
    a.onclick=()=>showMetrics(pairs.flat().filter(Boolean).map(r=>r.id));
    legend.append(node("span",labels[0]),node("span",labels[1]),a);chart.append(legend);
  }
  function showMetrics(ids) {
    state.group=state.measure=state.metricOS=state.metricCPU=state.metricVersion="";
    state.ids=ids;state.benchPage=0;
    benchControls();benchmarks();
    $("linked").tabIndex=-1;
  }
  function differences() {
    const all=(data.pairs||[]).filter(o=>o.comparison.startsWith("previous-"));
    $("differences").replaceChildren();
    if(!all.length) return;
    const byId=new Map(data.metrics.map(v=>[v.id,v]));
    const rows=all.map(p=>({p,now:byId.get(p.series),before:byId.get(p.reference)}));
    const count=rows.filter(v=>v.p.regression).length;
    const [item,body]=detail("difference",t("Сравнение с предыдущей версией","Comparison with previous version"),
      t(`Ухудшение в ${count} из ${rows.length} пар`,`${count} of ${rows.length} pairs worsened`),"Informational");
    const toolbar=node("div",undefined,"toolbar"),counter=node("p",undefined,"count");
    const result=node("div"),pager=node("div");
    result.id="pairRows";counter.id="pairCount";counter.setAttribute("aria-live","polite");pager.id="pairPages";
    const draw=()=>{
      const visible=rows.filter(({p,now:r})=>(!state.pairOS||r.platform===state.pairOS)
        &&(!state.pairArch||r.arch===state.pairArch)&&(!state.pairGroup||r.group===state.pairGroup)
        &&(!state.pairChange||(state.pairChange==="slower"?p.regression:!p.regression)));
      const begin=pages(pager.id,"pairPage",visible.length,8,draw,counter.id);
      result.replaceChildren();
      if(!visible.length) {
        empty(result.id,()=>{state.pairChange=state.pairOS=state.pairArch=state.pairGroup="";
          state.pairPage=0;render();$("filter-pairChange").focus();});
        return;
      }
      for(const {p,now,before} of visible.slice(begin,begin+8)){
        const line=node("div",undefined,"goal"),title=node("span");
        const a=link(`${now.platform} ${now.arch} · ${metricName(now.metric)} · ${p.statistic}`,"#linked");
        a.onclick=()=>showMetrics([p.reference,p.series]);
        title.append(a,node("small",`${groupName(now.group)} · ${caseName(now)}`));
        const precision=p.roundoff?3:pairPrecision(p.baseline,p.current);
        const value=node("strong",`${number(p.baseline,precision)} → ${number(p.current,precision)} ${unitName(p.unit)}`);
        const percent=p.percent==null||p.roundoff?"":` · ${p.percent>0?"+":""}${number(p.percent,2)}%`;
        const change=p.roundoff?t("погрешность округления","roundoff"):
          p.regression?t("ухудшение","worse"):p.delta===0?t("без изменений","unchanged"):t("улучшение","better");
        value.append(node("span",`${before.version} → ${now.version}${percent} · ${change}`,p.regression?"warn":"hint"));
        line.append(title,value);result.append(line);
      }
    };
    const refresh=()=>{state.pairPage=0;draw();};
    const metrics=rows.map(r=>r.now);
    toolbar.append(select("pairChange",t("Изменение","Change"),[["slower",t("Ухудшение","Worse")],
      ["other",t("Без ухудшения","Same or better")]],refresh),
      select("pairOS",t("Система","System"),options(metrics,"platform"),refresh),
      select("pairArch",t("Архитектура","Architecture"),options(metrics,"arch"),refresh),
      select("pairGroup",t("Сценарий","Scenario"),options(metrics,"group",groupName),refresh));
    body.append(node("p",t("Для скорости лучше большее значение, для затрат и задержки меньшее. В Linux для с/ГиБ учтена погрешность вычислений до 10⁻¹². Значимость различий не оценивали. В комплектах Linux разные версии движков.",
      "Higher throughput is better; lower costs and latency are better. Linux CPU s/GiB allow for floating-point roundoff at 10⁻¹². No significance tests. Linux packages include different engine versions."),"hint"),
      toolbar,counter,result,pager);
    $("differences").append(item); draw();
  }
  function resetTests(index=0) {
    state.os=state.status=state.target=state.study=state.query="";
    state.testPage=Math.floor(index/8);
    for (const field of ["os","status","target","study"]) {
      const input=$("filter-"+field);
      if(input) input.value="";
    }
    $("query").value="";
    tests();
  }
  function records(ids, parent) {
    if (!ids?.length) return;
    const links=node("div",undefined,"records");
    for (const id of ids) {
      const index=data.tests.findIndex(r=>r.id===id);
      if (index<0) continue;
      const row=data.tests[index];
      const a=link(`${text(row.title)} · ${row.arch}`,t("#label-test-","#en-label-test-")+id);
      a.onclick=event=>{
        if(event.ctrlKey||event.metaKey||event.shiftKey||event.altKey) return;
        event.preventDefault();
        const hash=a.hash;
        if(location.hash===hash) followLink();
        else location.hash=hash;
      };
      links.append(a);
    }
    parent.append(links);
  }
  function findings() {
    const rows = data.findings.filter(r=>(!state.risk || r.status===state.risk) && (!state.level || r.severity===state.level));
    set("riskCount",t("Замечаний: ","Findings: ")+rows.length);
    $("findings").replaceChildren(...rows.map(row=>{
      const [e,b]=detail(row.id,text(row.title),`${row.id} · ${row.component} · ${statusName(row.severity)}`,row.status);
      for (const [key,label] of [["impact",t("Последствия","Impact")],["fix",t("Изменение","Change")],["residual",t("Остаточный риск","Residual risk")]]) {
        const p=node("p");p.append(node("strong",label+". "),text(row[key]));b.append(p);
      }
      b.append(node("small",t("Код и проверка","Code and evidence")),...row.evidence.map(v=>node("code",v)));
      records(row.tests,b);
      return e;
    }));
    $("riskCount").hidden=!data.findings.length;
    if(!rows.length && data.findings.length) empty("findings",()=>{state.risk="";state.level="";render();$("filter-risk").focus();});
  }
  function study(row) {
    if(row.series==="measurement-attempts") return "interrupted";
    if(row.series==="native-entry") return "installed";
    if(row.earlier) return "previous";
    if(row.repeat_of || row.rerun) return "repeat";
    if(row.series==="client-controls") return "client";
    if(row.scenario && row.series===data.network?.primary.series) return "primary";
    if(row.scenario && row.series===data.network?.watch.series) return "watch";
    if(row.series===data.collection?.profile && row.series) return "performance";
    if(row.series==="supplementary" || row.series==="prototype") return "additional";
    return "other";
  }
  const studyName = key => ({
    primary:t("Linux: основная серия","Linux: main run"),
    watch:t("Linux: фильтр","Linux: filter checks"),
    repeat:t("Linux: повторы","Linux: repeats"),
    client:t("Linux: передача TCP-сокета","Linux: TCP handoff"),
    interrupted:t("Прерванные замеры","Interrupted measurements"),
    previous:t("Ранние опыты","Earlier trials"),
    performance:t("Основные замеры","Main benchmarks"),
    additional:t("Дополнительные замеры","Additional benchmarks"),
    installed:t("Команды CI на стенде","Local CI checks"),
    other:t("Другие проверки","Other checks")
  })[key];
  function network() {
    const box=$("network");
    box.hidden=!data.network;
    if (box.hidden) return;
    const {primary:r,watch:w}=data.network;
    const label=node("h3",t("Сеть и установка в Linux","Linux networking and installation"));
    const note=node("p",t(
      `${r.series}: код 0 вернули ${r.zero_exit} из ${r.count} команд. Восстановление сети подтверждено в ${r.restored} из ${r.tunnel} сценариев TUN. В ${r.strict} из ${r.controls} опытов с обеими контрольными посылками TAP не обнаружил запрещённого прямого TCP или UDP от команды до отключения.`,
      `${r.series}: ${r.zero_exit} of ${r.count} commands exited with code 0. Network restoration was confirmed in ${r.restored} of ${r.tunnel} TUN scenarios. In ${r.strict} of ${r.controls} trials with both control packets, TAP saw no unauthorized direct TCP or UDP from request to disconnect.`));
    const detail=node("p",t(
      `Проверка фильтра (${w.series}): полностью прошли ${w.outcomes.pass||0} из ${w.count} сценариев. Строгий интервал от команды до отключения прошли ${w.strict} из ${w.controls} опытов с двумя контрольными посылками. Ранние сбои и повторы доступны в фильтре «Серия».`,
      `Filter checks (${w.series}): ${w.outcomes.pass||0} of ${w.count} scenarios passed in full. Of the trials with both control packets, ${w.strict} of ${w.controls} passed the full request-to-disconnect interval. Use Run to find earlier failures and repeats.`),"hint");
    detail.append(" ",link(t("Протоколы Linux","Linux records"),"./supporting/linux-scenarios.json"));
    box.replaceChildren(label,note,detail);
    records(data.tests.filter(v=>["primary","watch"].includes(study(v))&&v.result!=="pass").map(v=>v.id),box);
  }
  const searches = new Map();
  function searchable(row) {
    if(!searches.has(row)) searches.set(row,JSON.stringify(row).toLowerCase());
    return searches.get(row);
  }
  function tests() {
    const q=state.query.trim().toLowerCase();
    const scope=data.tests.filter(r=>(!state.os||state.os===r.platform)&&(!state.study||state.study===study(r))
      && (!state.target || state.target===r.arch) && (!q || searchable(r).includes(q)));
    for (const b of $("outcomes").children) {
      const key=b.dataset.result;
      b.setAttribute("aria-pressed",String(state.status===key));
      b.textContent=`${statusName(key)}: ${number(scope.filter(r=>r.result===key).length)}`;
    }
    const rows=scope.filter(r=>!state.status||state.status===r.result);
    const start=pages("testPages","testPage",rows.length,8,tests,"testCount");
    $("tests").replaceChildren(...rows.slice(start,start+8).map(row=>{
      const source=[row.earlier?studyName("previous"):null,row.platform,row.arch,text(row.method),
        row.seconds == null? null : number(row.seconds)+t(" с"," s")].filter(Boolean).join(" · ");
      const [e,b]=detail("test-"+row.id,text(row.title),source,row.result);
      b.append(node("small",[row.id,row.series].filter(Boolean).join(" · "),"identifier"));
      for (const [key,label] of [["expected",t("Ожидание","Expected")],["observed",t("Наблюдение","Observed")],
        ["limits",t("Границы","Limits")],["reproduce",t("Повтор","Reproduce")]]) if(row[key]) {
        const p=node("p");p.append(node("strong",label+". "),node(key==="reproduce"?"code":"span",text(row[key])));b.append(p);
      }
      if (row.source && /^(raw|supporting)\/[a-z0-9][a-z0-9_.-]*\.json$/.test(row.source)
          && Object.hasOwn(data.input_sha256,row.source)) {
        const samples=node("p");
        samples.append(link(t("Открыть исходный JSON","Open raw JSON"),"./"+row.source));
        b.append(samples);
      }
      if(row.warnings?.length) b.append(node("p",t("Предупреждения: ","Warnings: ")+row.warnings.join(", "),"warn"));
      const related=row.repeat_of?[row.repeat_of]:data.tests.filter(v=>v.repeat_of===row.id).map(v=>v.id);
      if(related.length) {
        b.append(node("small",row.repeat_of?t("Исходная проверка","Original check"):t("Повторы","Repeats")));
        records(related,b);
      }
      const attempts=row.completed_as?[row.completed_as]:data.tests.filter(v=>v.completed_as===row.id).map(v=>v.id);
      if(attempts.length) {
        b.append(node("small",row.completed_as?t("Завершённый замер","Completed measurement"):
          t("Прерванные попытки","Interrupted attempts")));
        records(attempts,b);
      }
      if(row.timing?.length) b.append(...row.timing.map(v=>node("code",v)));
      if (row.checks?.length) {
        b.append(node("small",t("Протокол стенда","Fixture output")));
        const ul=node("ul");ul.append(...row.checks.map(v=>node("li",v)));b.append(ul);
      }
      return e;
    }));
    if (!rows.length) empty("tests",()=>{resetTests();$("query").focus();});
  }
  function goals() {
    const rows=data.targets||[];
    $("targets").replaceChildren();
    if (!rows.length) return;
    const count=rows.filter(v=>!v.met).length;
    const [item,body]=detail("targets",t("Цели испытаний","Fixture targets"),
      t(`Не достигнуто: ${count} из ${rows.length}`,`${count} of ${rows.length} missed`),count?"partial":"pass");
    const label=node("label"),only=node("input");
    label.id="targetSwitch";only.type="checkbox";only.checked=state.missed && !!count;
    label.append(only,t("Только недостигнутые цели","Only missed targets"));
    body.append(node("p",t("Границы относятся к сценариям стенда. У x86_64 использованы Rosetta и QEMU.",
      "Thresholds apply to the fixtures. x86_64 uses Rosetta and QEMU."),"hint"),label);
    label.hidden=!count;
    const byId=new Map(data.metrics.map(v=>[v.id,v]));
    for(const goal of rows) {
      const metric=byId.get(goal.series);
      const line=node("div",undefined,"goal");
      const series=node("span");
      const a=link(`${metric.platform} ${metric.arch} · ${metricName(metric.metric)}`,"#linked");
      a.onclick=()=>showMetrics(goal.reference?[goal.reference,goal.series]:[goal.series]);
      series.append(a,node("small",caseName(metric)));
      const statistic=({"p95-difference":t("p95 к sing-box","p95 vs sing-box"),
        "p50-ratio":t("p50 от sing-box","p50 relative to sing-box"),
        "p50-change":t("p50 со сбором к режиму без сбора","p50 monitoring on vs off"),
        "max-absolute":t("Макс. отклонение","Max deviation")})[goal.statistic]||goal.statistic;
      const operator=({"<=":"≤",">=":"≥"})[goal.operator]||goal.operator;
      const precision=pairPrecision(goal.value,goal.threshold);
      const right=node("strong",`${quantity(goal.value,goal.unit,precision)} · ${operator} ${quantity(goal.threshold,goal.unit)}`);
      right.append(node("span",statistic+" · "+(goal.met?t("достигнуто","met"):t("не достигнуто","missed")),goal.met?"ok":"warn"));
      line.dataset.met=String(goal.met);line.hidden=only.checked&&goal.met;
      line.append(series,right);body.append(line);
    }
    only.onchange=()=>{
      state.missed=only.checked;
      for (const line of body.querySelectorAll(".goal"))line.hidden=only.checked&&line.dataset.met==="true";
    };
    $("targets").append(item);
  }
  function benchControls() {
    const refresh=()=>{state.ids=[];state.benchPage=0;benchmarks();};
    $("benchControls").replaceChildren(
      select("metricOS",t("Система","System"),options(data.metrics,"platform"),refresh),
      select("metricCPU",t("Архитектура","Architecture"),options(data.metrics,"arch"),refresh),
      select("metricVersion",t("Версия","Version"),options(data.metrics,"version",versionName),refresh),
      select("group",t("Сценарий","Scenario"),options(data.metrics,"group",groupName),()=>{
        state.measure="";benchControls();refresh();$("filter-group").focus({preventScroll:true});
      }),
      select("measure",t("Метрика","Metric"),options(data.metrics.filter(r=>!state.group||r.group===state.group),"metric",metricName),refresh));
  }
  function versionName(v) {
    return v==="prototype"?t("Прототип","Prototype"):v;
  }
  function benchmarks() {
    $("linked").hidden=!state.ids.length;
    if (state.ids.length) {
      const reset=node("button",t("Все измерения","All measurements"));
      reset.onclick=()=>{showMetrics([]);$("filter-metricOS").focus();};
      $("linked").replaceChildren(node("span",t("Выбранные измерения","Selected measurements")),reset);
    }
    const rows=state.ids.length ? state.ids.map(id=>data.metrics.find(r=>r.id===id)) :
      data.metrics.filter(r=>(!state.metricOS || r.platform===state.metricOS)
      && (!state.metricCPU||state.metricCPU===r.arch) && (!state.metricVersion||state.metricVersion===r.version)
      && (!state.group||state.group===r.group) && (!state.measure||state.measure===r.metric));
    const start=pages("benchPages","benchPage",rows.length,10,benchmarks,"benchCount");
    if (!rows.length) {
      if(data.metrics.length) empty("numbers",()=>{state.group=state.measure=state.metricOS=state.metricCPU=state.metricVersion="";state.benchPage=0;benchControls();benchmarks();$("filter-group").focus();});
      return;
    }
    const table=node("table"), h=table.createTHead().insertRow();
    table.setAttribute("aria-label",t("Результаты измерений","Measurement results"));
    for (const key of [t("Измерение","Measurement"),"n","min","p50","p95","p99","max"]) {
      const cell=node("th",key);cell.scope="col";h.append(cell);
    }
    const body=table.createTBody();
    for (const row of rows.slice(start,start+10)) {
      const tr=body.insertRow(), label=node("th");
      label.scope="row";tr.append(label);
      const unit=unitName(row.unit);
      label.append(node("strong", `${metricName(row.metric)}, ${unit}`),
        node("small",`${row.platform} ${row.arch} · ${versionName(row.version)}`),node("small",`${groupName(row.group)} · ${caseName(row)}`));
      const refs=node("small",undefined,"samples");
      const sources=row.source.split(";");
      for(const [index,path] of sources.entries()){
        if(!/^(?:raw|supporting)\/[a-z0-9][a-z0-9_.-]*\.json$/.test(path)||!Object.hasOwn(data.input_sha256,path))continue;
        const a=link(sources.length>1?`JSON ${index+1}`:"JSON","./"+path);
        a.setAttribute("aria-label",t("Выборка ","Sample ")+row.id+": "+path);
        refs.append(a);
      }
      label.append(refs);
      if(row.missing) label.append(node("small",`${t("Пропущено","Missing")}: ${number(row.missing)}`,"warn"));
      for(const field of ["n","min","p50","p95","p99","max"])tr.insertCell().textContent=number(row[field],3);
    }
    $("numbers").replaceChildren(table);
  }
  function packages() {
    $("packages").replaceChildren(...data.artifacts.filter(a=>!state.files||a.platform===state.files).map(a=>{
      const item=node("div",undefined,"package"), title=node("div",undefined,"row");
      const size=data.payload_bytes?.[a.name],unit=unitName("MiB");
      const contents=size?` · ${number(size/2**20,2)} ${unit} ${t("после распаковки","unpacked")}`:"";
      title.append(node("strong",a.name),node("small",`${a.arch} · ${number(a.bytes/2**20,2)} ${unit}${contents}`));
      item.append(title,node("code",a.sha256));return item;
    }));
  }
  function guides() {
    const docs=data.guides?.[state.lang];
    $("dataflow").hidden=!docs;
    if(!docs)return;
    function choose(id,items,refresh){
      const input=$(id);
      input.replaceChildren(...items.map((entry,i)=>new Option(entry.title,String(i))));
      input.value=String(state[id]);
      input.onchange=()=>{state[id]=input.selectedIndex;refresh();};
      refresh();
    }
    set("flowNote",t("Сплошные стрелки показывают путь трафика. Пунктиром отмечены команды, дескрипторы и метаданные. Схема описывает устройство режима. Фактический результат смотрите в проверках.",
      "Solid arrows trace traffic. Dotted arrows show commands, descriptors and metadata. The diagram describes the design. See Checks for observations."));
    set("diagramLabel",t("Система и режим","Platform and mode"));
    $("mermaidLabel").replaceChildren(icon("right"),node("span",t("Исходный текст Mermaid","Mermaid source")));
    $("mermaidLabel").firstChild.classList.add("arrow");
    choose("diagram",docs.paths,()=>{
      const path=docs.paths[state.diagram];
      set("mermaidText",path.mermaid);
      const title=node("h3",path.title,"selectedTitle");
      const sets=[false,true].map(control=>{
        const group=node("div",undefined,control?"pathGroup control":"pathGroup");
        const heading=node("h4",control?t("Управление и метаданные","Control and metadata"):t("Трафик","Traffic"));
        const list=node("ul");
        list.setAttribute("aria-label",path.title+" · "+heading.textContent);
        for(const connection of path.edges.filter(v=>v.control===control)){
          const item=node("li"),annotation=node("span",connection.label,"arrowText");
          const first=node("span",path.labels[connection.sender],"endpoint");
          const last=node("span",path.labels[connection.receiver],"endpoint");
          first.prepend(node("span",t("Отправитель: ","From: "),"sr"));
          last.prepend(node("span",t("Получатель: ","To: "),"sr"));
          item.append(first,annotation,last);list.append(item);
        }
        group.append(heading,list);return group;
      });
      $("connections").replaceChildren(title,...sets);
    });
    set("privacyTitle",t("Конфиденциальность","Privacy"));
    set("privacyNote",docs.privacy.intro);
    set("policyLabel",t("Раздел политики","Policy section"));
    choose("policy",docs.privacy.sections,()=>{
      const section=docs.privacy.sections[state.policy],body=$("policyBody");
      body.replaceChildren(node("h4",section.title,"selectedTitle"));
      for (const [b,part] of section.blocks.entries()) {
        if(part.text){body.append(node("p",part.text));continue;}
        for(const [i,row] of part.rows.entries()){
          const entry=node("details"),summary=node("summary"),arrow=icon("right"),description=node("dl");
          entry.id=`policy-${state.policy}-${b}-${i}`;
          arrow.classList.add("arrow");
          summary.append(arrow,node("strong",row[0]));
          for(let index=1;index<row.length;index++)
            description.append(node("dt",part.headers[index]),node("dd",row[index]));
          entry.append(summary,description);body.append(entry);
        }
      }
    });
  }
  function render() {
    const open = Array.from(document.querySelectorAll("details[open]"),e=>e.id);
    const v=data.versions;
    document.documentElement.lang=state.lang;
    document.documentElement.dataset.theme=state.theme;
    document.title=`Flow ${v.version} · ${t("Отчёт о проверке","Verification report")}`;
    set("skip",t("К содержанию","Skip to content"));
    set("version",`macOS ${v.version} (${v.build}) · Linux ${v.linux}`);
    set("date",new Intl.DateTimeFormat(state.lang,{dateStyle:"medium",timeZone:"UTC"}).format(new Date(data.date)));
    set("origin", data.source.dirty?t("Рабочая копия","Working tree"):t("Коммит","Commit"));
    set("head",data.source.head.slice(0,12));
    set("language",t("English","Русский"));
    $("language").lang=t("en","ru");
    const dark=state.theme==="dark";
    document.querySelector('meta[name="theme-color"]').content=dark?"#202931":"#f2f5f7";
    const change=dark?t("Светлая тема","Light mode"):t("Тёмная тема","Dark mode");
    $("theme").replaceChildren(icon(dark?"light":"dark"));
    $("theme").title=change;$("theme").setAttribute("aria-label",change);
    $("print").replaceChildren(icon("print"),t("Печать / PDF","Print / PDF"));
    $("toc").replaceChildren(icon("toc"),t("Разделы","Sections"));
    $("nav").setAttribute("aria-label",t("Разделы отчёта","Report sections"));
    $("nav").replaceChildren(...[
      ["overview","Обзор","Overview"],["security","Безопасность","Security"],
      ...(data.guides?[["dataflow","Данные и права","Data and access"]]:[]),
      ["compatibility","Совместимость","Compatibility"],["checks","Проверки","Checks"],
      ["performance","Измерения","Measurements"],["distribution","Файлы и состав","Files and inventory"]
    ].map(([id,ru,en])=>{
      const title=t(ru,en),a=link(title,"#"+id);a.prepend(icon(id));
      if(id!=="overview") $(id).querySelector("h2").textContent=title;
      return a;
    }));
    document.querySelector("h1").textContent=t("Проверка сборки Flow","Flow build verification");
    set("verdict",text(data.verdict));
    set("changed",t("Что изменилось","Changes"));
    set("limitsTitle",t("Что ещё нужно проверить","Remaining checks"));
    overview();
    set("review",text(data.review));
    $("riskControls").replaceChildren(select("risk",t("Состояние","Status"),options(data.findings,"status",statusName),findings),
      select("level",t("Риск","Severity"),options(data.findings,"severity",statusName),findings));
    $("riskControls").hidden=!data.findings.length;findings();
    guides();
    set("compatNote",t("Статус относится к указанному сценарию. Rosetta и QEMU выполняют код x86_64 на ARM64. Нажмите строку, чтобы увидеть границы проверки.",
      "Each status applies to the stated scope. Rosetta and QEMU run x86_64 code on ARM64. Expand a row to see limitations."));
    $("platforms").replaceChildren(...data.compatibility.map(row=>{
      const [e,b]=detail("platform-"+row.id,text(row.title),text(row.note),row.status);
      b.append(node("p",text(row.scope)));records(row.tests,b);return e;
    }));
    network();
    set("checkNote",t("Числа ниже показывают количество записей с учётом поиска, системы, архитектуры и серии. Сообщения программ сохранены на языке оригинала.",
      "Counts below reflect the search, system, architecture and run filters. Program output retains its original language."));
    const search=node("input"),label=node("label",t("Поиск по протоколам","Search results"));
    search.type="search";search.id="query";search.value=state.query;search.placeholder=t("Например, DNS","Try DNS");
    search.autocapitalize="off";search.spellcheck=false;search.enterKeyHint="search";
    search.oninput=()=>{state.query=search.value;state.testPage=0;tests();};label.append(search);
    const refresh=()=>{state.testPage=0;tests();};
    const studies=["primary","watch","repeat","client","previous","performance","interrupted","additional","installed","other"]
      .filter(k=>data.tests.some(row=>study(row)===k));
    if (!data.network) set("checkNote",t("Счётчики учитывают поиск, систему и архитектуру. Сообщения программ сохранены на языке оригинала.",
      "Counts reflect the search, system and architecture filters. Program output retains its original language."));
    $("testControls").replaceChildren(...(data.network?[select("study",t("Серия","Run"),studies.map(k=>[k,studyName(k)]),refresh)]:[]),
      select("os",t("Система","System"),options(data.tests,"platform"),refresh),
      select("target",t("Архитектура","Architecture"),options(data.tests,"arch"),refresh),
      select("status",t("Результат","Result"),options(data.tests,"result",statusName),refresh),label);
    $("outcomes").replaceChildren(...options(data.tests,"result").map(([key])=>{
      const b=node("button");
      b.dataset.result=key;
      b.onclick=()=>{$("filter-status").value=state.status=state.status===key?"":key;refresh();};
      return b;
    }));
    tests();
    set("benchNote",t("n — число измерений, p50 — медиана. p95 и p99 рассчитаны по ближайшему рангу. При n < 20 и n < 100 соответственно они совпадают с максимумом. Для одного значения они не приведены. Прочерк означает, что данных нет.",
      "n counts observations; p50 is the median. Nearest-rank p95 and p99 equal the maximum below 20 and 100 samples respectively. Both are omitted for a single value. A dash means no data."));
    if(data.supplementary?.length) $("benchNote").append(t(
      ` В основной серии ${number(primaryCount)} показателей, в дополнительных опытах ${number(data.supplementary.length)}. Они выгружаются в разные CSV.`,
      ` The main run has ${number(primaryCount)} metrics and separate trials add ${number(data.supplementary.length)}. They have separate CSV files.`));
    $("observations").replaceChildren(...data.observations.map(v=>node("p",text(v))));
    differences();goals();benchControls();benchmarks();$("benchControls").hidden=!data.metrics.length;
    for(const id of ["benchNote","benchCount","numbers"])$(id).hidden=!data.metrics.length;
    $("numbers").setAttribute("aria-label",t("Таблица измерений с горизонтальной прокруткой","Scrollable measurements table"));
    set("hashNote",text(data.distribution)+(Object.keys(data.payload_bytes||{}).length?
      t(" Размер после распаковки учитывает файлы пакета. Место для системных зависимостей зависит от устройства.",
        " Unpacked sizes cover package files. System dependencies require additional space depending on your device."):""));
    $("fileControls").replaceChildren(select("files",t("Платформа","Platform"),options(data.artifacts,"platform"),packages));
    packages();
    set("ingredients",t("Инструменты и состав","Tools and inventory"));
    $("tools").replaceChildren(line(t("Компоненты SBOM без установщиков","SBOM components excluding installers"),number(data.components)),
      ...Object.entries(data.tools).map(([k,v])=>line(k,v)));
    set("sourceTitle",t("Исходники","Source"));
    $("source").replaceChildren(line(t("Дата отчёта, UTC","Report time, UTC"),new Date(data.date).toISOString().slice(0,19).replace("T"," ")),
      node("p",data.source.dirty?
      t("Есть незакоммиченные правки. HEAD соответствует основе рабочей копии.","Uncommitted edits are present. HEAD identifies the base commit."):
      t("Рабочая копия чистая.","Clean checkout.")),node("code","HEAD "+data.source.head),
      node("code",`SHA-256 (${filesCount(data.source.files)}) ${data.source.source_sha256}`));
    if(data.collection?.run) {
      $("source").append(node("p",t("Основная серия измерений","Primary measurement run")),
        node("code",`${data.collection.profile} · ${data.collection.run.id}`),
        node("code",`SHA-256 (${filesCount(Object.keys(data.collection.run.files).length)}) ${data.collection.run.fixture_sha256}`));
    }
    if(data.workflow) {
      $("source").append(line(t("Запуск CI","CI run"),`${data.workflow.id} · ${t("попытка","attempt")} ${data.workflow.attempt}`),
        node("code",`https://github.com/${data.workflow.repository}/actions/runs/${data.workflow.id}/attempts/${data.workflow.attempt}`));
    }
    set("readMore",t("Данные отчёта","Report data"));
    const fileList=[[data.kind==="ci"?t("Сводка CI","CI summary"):t("Аудит","Audit"),t("security-audit.md","security-audit.en.md")],
      [t("Данные JSON","Report JSON"),"report.json"],["SHA-256","checksums.sha256"],
      ["CycloneDX","sbom.cdx.json"],[t("Проверки","Tests"),"test-results.json"],[t("Совместимость","Compatibility"),"compatibility.json"],
      [t("Измерения","Metrics"),"performance.json"],[t("Сводка CSV","Summary CSV"),"performance.csv"],
      [t("Выборки CSV","Samples CSV"),"samples.csv"],[t("Файлы отчёта","Report checksums"),"report-files.sha256"]];
    if(data.input_sha256["supporting/scans.json"]) fileList.push([t("Результаты сканеров","Scanner results"),"supporting/scans.json"]);
    if(data.guides) fileList.push([t("Схемы и политика","Diagrams and policy"),"guide-sources.json"]);
    for(const key of Object.keys(data.input_sha256)){
      const target=/^supporting\/go-((?:mac|linux)-(?:arm64|amd64|x86_64))\.json$/.exec(key);
      if(target)fileList.push(["govulncheck "+target[1],key]);
    }
    if(data.input_sha256["supporting/builds.json"]) fileList.push([t("Сверка сборок","Build comparison"),"supporting/builds.json"]);
    if(data.input_sha256["supporting/linux-benchmarks.json"]) fileList.push([t("Измерители Linux","Linux benchmark tools"),"supporting/linux-benchmarks.json"]);
    if(data.input_sha256["supporting/environments.json"]) fileList.push([t("Образы и пакеты стенда","Fixture images and packages"),"supporting/environments.json"]);
    if(data.input_sha256["supporting/measurement-capabilities.json"]) fileList.push([t("Доступность счётчиков","Counter availability"),"supporting/measurement-capabilities.json"]);
    if(data.input_sha256["supporting/toolkit-summary.json"]) fileList.push([t("Стенд GTK и Qt","GTK and Qt fixture"),"supporting/toolkit-summary.json"]);
    if(data.input_sha256["supporting/replication.json"]) fileList.push([t("Ранние попытки","Earlier attempts"),"supporting/replication.json"]);
    if(data.input_sha256["supporting/interrupted.json"]) fileList.push([t("Прерванная серия","Interrupted run"),"supporting/interrupted.json"]);
    for (const [file,ru,en] of [
      ["previous-network","Ранняя проверка сети","Earlier network tests"],
      ["linux-scenarios","Основная серия Linux и фильтр","Linux main and filter runs"],
      ["linux-repeats","Повторы Linux","Linux repeats"],
      ["history-network","Проверки до исправления истории","Before the history fix"],
      ["history-observations","Запись по согласию","Opt-in recording checks"],
      ["earlier-06","Сборка до изменения UDP","Build before the UDP changes"],
      ["earlier-06-linux-scenarios","Предыдущая серия Linux","Previous Linux run"],
      ["earlier-06-linux-repeats","Повторы предыдущей серии Linux","Previous Linux repeats"],
      ["before-series","До исправления прокси","Before the proxy fix"],
      ["peer-observations","Отказы соединений","Connection refusals"],
      ["report-guards","Проверки самого отчёта","Report verification tests"],
      ["desktop-controls","Повторы GTK и AT-SPI","GTK and AT-SPI rechecks"],
      ["client-controls","Передача TCP-сокета: клиент","TCP handoff client controls"],
      ["native-entry","Локальный прогон команд CI","Local CI entry point checks"]
    ]) {
      const path=`supporting/${file}.json`;
      if(data.input_sha256[path])fileList.push([t(ru,en),path]);
    }
    if(data.input_sha256["supporting/xhttp-summary.json"]) fileList.push([t("Сравнение с Xray","Xray comparison"),"supporting/xhttp-summary.json"]);
    if(data.input_sha256["supporting/udp-tail-summary.json"]) fileList.push([t("Поздние ответы UDP","Late UDP replies"),"supporting/udp-tail-summary.json"]);
    for (const key of Object.keys(data.input_sha256)) {
      const inv=/^inventories\/((?:mac|linux)-(?:arm64|amd64|x86_64))\.cdx\.json$/.exec(key);
      if(inv)fileList.push(["SBOM "+inv[1],key]);
    }
    if(data.metrics.length) fileList.push([t("Сравнения CSV","Comparisons CSV"),"pairs.csv"],[t("Цели CSV","Targets CSV"),"targets.csv"]);
    if(data.supplementary?.length) fileList.push([t("Дополнительные опыты CSV","Additional trials CSV"),"additional-performance.csv"],
      [t("Дополнительные выборки CSV","Additional samples CSV"),"additional-samples.csv"]);
    $("files").replaceChildren(...fileList.map(([label,file])=>link(label,"./"+file)));
    set("endNote",t("Печать учитывает текущие фильтры и страницы таблиц.","Printing uses the current filters and table pages."));
    set("top",t("К обзору","Overview"));
    for (const id of open) if($(id)) $(id).open=true;
    highlight();
  }
  function highlight() {
    const sections=[...document.querySelectorAll("main section:not([hidden])")];
    const current=sections.filter(s=>s.getBoundingClientRect().top<=Math.min(160,innerHeight/3)).pop() || sections[0];
    for(const a of $("nav").children) {
      if(a.hash==="#"+current.id) a.setAttribute("aria-current","location");
      else a.removeAttribute("aria-current");
    }
  }
  function followLink() {
    const section=/^#en-(overview|security|dataflow|compatibility|checks|performance|distribution)$/.exec(location.hash);
    if(section){
      if(state.lang!=="en") {state.lang="en";render();}
      const target=$(section[1]);
      if(!target.hidden) {target.focus({preventScroll:true});target.scrollIntoView({block:"start"});highlight();}
      return;
    }
    const match=/^#(en-)?(label-(?:test-|platform-)?[a-zA-Z0-9_.-]+)$/.exec(location.hash);
    if(!match)return;
    const id=match[2];
    if(match[1] && state.lang!=="en") {state.lang="en";render();}
    if(id.startsWith("label-test-")&&!$(id)) {
      const index=data.tests.findIndex(r=>"label-test-"+r.id===id);
      if(index<0)return;
      resetTests(index);
    }else if(!$(id)&&data.findings.some(r=>"label-"+r.id===id)) {
      state.risk=state.level="";$("filter-risk").value=$("filter-level").value="";
      findings();
    }
    const destination=$(id);
    if(destination?.tagName!=="SUMMARY")return;
    destination.parentElement.open=true;
    destination.focus({preventScroll:true});
    destination.scrollIntoView({block:"start"});highlight();
  }
  $("language").onclick=()=>{state.lang=t("en","ru");render();};
  $("theme").onclick=()=>{state.theme=state.theme==="dark"?"light":"dark";render();};
  $("print").onclick=()=>window.print();
  const narrow=matchMedia("(max-width:51rem)");
  function menu(open){
    $("toc").hidden=!narrow.matches;
    $("toc").setAttribute("aria-expanded",String(open && narrow.matches));
    $("nav").hidden=narrow.matches&&!open;
  }
  $("toc").onclick=()=>menu($("nav").hidden);
  $("nav").onclick=event=>{if(event.target.closest("a"))menu(false);};
  narrow.addEventListener("change",()=>menu(false));
  document.addEventListener("keydown",event=>{
    if(event.key==="Escape" && narrow.matches && !$("nav").hidden){
      menu(false);$("toc").focus();
    }
  });
  menu(false);
  const openedForPrint=[];
  function printFilters() {
    for (const toolbar of document.querySelectorAll(".toolbar")) {
      const selected=[...toolbar.querySelectorAll("select")].filter(s=>s.value)
        .map(s=>s.parentElement.firstChild.textContent+": "+s.selectedOptions[0].textContent);
      if(toolbar.id==="testControls" && state.query.trim()) selected.push(t("С поиском","Search applied"));
      if(selected.length) toolbar.after(node("p",selected.join(" · "),"printFilters"));
    }
    if ($("targetSwitch")?.querySelector("input").checked) {
      $("targetSwitch").after(node("p",$("targetSwitch").textContent,"printFilters"));
    }
  }
  const clearPrintFilters=()=>document.querySelectorAll(".printFilters").forEach(e=>e.remove());
  window.addEventListener("beforeprint",()=>{
    clearPrintFilters();printFilters();
    for (const item of document.querySelectorAll("main details:not(#mermaid):not([open])")) {
      item.open=true;openedForPrint.push(item);
    }
  });
  window.addEventListener("afterprint",()=>{
    clearPrintFilters();
    for(const item of openedForPrint.splice(0))item.open=false;
  });
  window.addEventListener("scroll",highlight,{passive:true});
  window.addEventListener("hashchange",followLink);
  render();
  followLink();
})();
