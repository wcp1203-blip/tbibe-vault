// Sign-in state and the list of files sent to the signed-in user.
//
// The session token is in an HttpOnly cookie this script cannot read; the
// browser attaches it to same-origin requests. Nothing is decrypted here
// (ADR-001, decision 1): downloads are ciphertext, and the page hands the
// user the CLI command that decrypts them.
"use strict";

const $ = (id) => document.getElementById(id);

const SECTIONS = ["loading", "signed-out", "signed-in", "error"];

function show(id) {
  for (const section of SECTIONS) $(section).hidden = section !== id;
}

function announce(message) {
  $("toast").textContent = message;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(1)} GB`;
}

const relative = new Intl.RelativeTimeFormat("zh-Hant", { numeric: "auto" });
const absolute = new Intl.DateTimeFormat("zh-Hant", { dateStyle: "medium", timeStyle: "short" });

function formatRelative(date) {
  const seconds = (date.getTime() - Date.now()) / 1000;
  const steps = [
    [60, "second"], [60, "minute"], [24, "hour"], [7, "day"], [4.35, "week"], [12, "month"],
  ];
  let value = seconds;
  for (const [size, unit] of steps) {
    if (Math.abs(value) < size) {
      return unit === "second" ? "剛剛" : relative.format(Math.round(value), unit);
    }
    value /= size;
  }
  return relative.format(Math.round(value), "year");
}

// A file id is 32 hex characters naming the recipient (the same for every
// file in this list) and 32 random ones. Show the start of the random part
// so the user can tell files apart and match them to the CLI's output.
function shortId(id) {
  return id.slice(32, 40);
}

async function copyText(text, code) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // No clipboard access (an http page, or permission refused): select the
    // command so the user can copy it by hand.
    const range = document.createRange();
    range.selectNodeContents(code);
    const selection = getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    return false;
  }
}

function cell(row, label, className) {
  const td = row.insertCell();
  td.dataset.label = label;
  if (className) td.className = className;
  return td;
}

function fileRow(file) {
  const row = document.createElement("tr");
  const command = `tbibe-vault receive ${file.id} -o 檔名`;

  const name = cell(row, "檔案", "file-name");
  const tag = document.createElement("code");
  tag.className = "file-id";
  tag.textContent = shortId(file.id);
  tag.title = file.id;
  name.append(tag);

  const uploadedAt = new Date(file.uploaded_at);
  const uploaded = cell(row, "上傳時間");
  const time = document.createElement("time");
  time.dateTime = uploadedAt.toISOString();
  time.textContent = formatRelative(uploadedAt);
  time.title = absolute.format(uploadedAt);
  const exact = document.createElement("span");
  exact.className = "exact";
  exact.textContent = absolute.format(uploadedAt);
  uploaded.append(time, exact);

  cell(row, "大小", "num").textContent = formatSize(file.size);

  const decrypt = document.createElement("div");
  decrypt.className = "command";
  cell(row, "解密指令", "command-cell").append(decrypt);
  const code = document.createElement("code");
  code.textContent = command;
  code.title = command;
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "button small";
  copy.textContent = "複製";
  copy.setAttribute("aria-label", `複製檔案 ${shortId(file.id)} 的解密指令`);
  copy.addEventListener("click", async () => {
    const copied = await copyText(command, code);
    copy.textContent = copied ? "已複製" : "已選取";
    copy.classList.toggle("done", copied);
    announce(copied ? "解密指令已複製" : "無法存取剪貼簿，已選取指令，請手動複製");
    setTimeout(() => {
      copy.textContent = "複製";
      copy.classList.remove("done");
    }, 1500);
  });
  decrypt.append(code, copy);

  const download = cell(row, "下載", "download-cell");
  const link = document.createElement("a");
  link.className = "button";
  link.href = `/api/files/${file.id}`;
  link.download = `${file.id.slice(0, 16)}.tbv`;
  link.textContent = "下載密文";
  link.setAttribute("aria-label", `下載檔案 ${shortId(file.id)} 的密文`);
  download.append(link);

  return row;
}

async function loadFiles() {
  const listing = await fetch("/api/files");
  if (!listing.ok) throw new Error(`檔案服務回應 ${listing.status}`);
  const files = await listing.json();
  files.reverse(); // newest first
  $("files").tBodies[0].replaceChildren(...files.map(fileRow));
  $("files").hidden = files.length === 0;
  $("empty").hidden = files.length !== 0;
  $("count").textContent = files.length;
  $("count").hidden = files.length === 0;
  return files.length;
}

async function main() {
  show("loading");
  const session = await fetch("/auth/session");
  if (session.status === 401) {
    $("account").hidden = true;
    show("signed-out");
    return;
  }
  if (!session.ok) throw new Error(`身分驗證服務回應 ${session.status}`);
  $("identity").textContent = (await session.json()).identity;
  $("account").hidden = false;

  await loadFiles();
  show("signed-in");
}

function fail(error) {
  $("error-message").textContent = error.message;
  show("error");
}

$("logout").addEventListener("click", async () => {
  $("logout").disabled = true;
  $("logout").textContent = "登出中…";
  // Reload either way: the page then shows whatever the session now is.
  await fetch("/auth/logout", { method: "POST" }).catch(() => {});
  location.reload();
});

$("refresh").addEventListener("click", async () => {
  const button = $("refresh");
  button.disabled = true;
  button.classList.add("busy");
  try {
    const count = await loadFiles();
    announce(`已更新，共 ${count} 個檔案`);
  } catch (error) {
    fail(error);
  } finally {
    button.disabled = false;
    button.classList.remove("busy");
  }
});

$("retry").addEventListener("click", () => main().catch(fail));

main().catch(fail);
