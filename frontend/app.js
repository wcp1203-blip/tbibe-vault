// Sign-in state and the list of files sent to the signed-in user.
//
// The session token is in an HttpOnly cookie this script cannot read; the
// browser attaches it to same-origin requests. Nothing is decrypted here
// (ADR-001, decision 1): downloads are ciphertext, and the page hands the
// user the CLI command that decrypts them.
"use strict";

const $ = (id) => document.getElementById(id);

function show(id) {
  $("loading").hidden = true;
  $(id).hidden = false;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

function fileRow(file) {
  const row = document.createElement("tr");
  const command = `tbibe-vault receive ${file.id} -o 檔名`;

  const uploaded = row.insertCell();
  uploaded.textContent = new Date(file.uploaded_at).toLocaleString();

  const size = row.insertCell();
  size.textContent = formatSize(file.size);

  const decrypt = document.createElement("div");
  decrypt.className = "command";
  row.insertCell().append(decrypt);
  const code = document.createElement("code");
  code.textContent = command;
  code.title = command;
  const copy = document.createElement("button");
  copy.type = "button";
  copy.textContent = "複製";
  copy.addEventListener("click", async () => {
    await navigator.clipboard.writeText(command);
    copy.textContent = "已複製";
    setTimeout(() => { copy.textContent = "複製"; }, 1500);
  });
  decrypt.append(code, copy);

  const download = row.insertCell();
  const link = document.createElement("a");
  link.href = `/api/files/${file.id}`;
  link.download = `${file.id.slice(0, 16)}.tbv`;
  link.textContent = "下載密文";
  download.append(link);

  return row;
}

async function main() {
  const session = await fetch("/auth/session");
  if (session.status === 401) {
    show("signed-out");
    return;
  }
  if (!session.ok) throw new Error(`身分驗證服務回應 ${session.status}`);
  $("identity").textContent = (await session.json()).identity;
  $("account").hidden = false;

  const listing = await fetch("/api/files");
  if (!listing.ok) throw new Error(`檔案服務回應 ${listing.status}`);
  const files = await listing.json();
  files.reverse(); // newest first
  $("files").tBodies[0].replaceChildren(...files.map(fileRow));
  $(files.length ? "files" : "empty").hidden = false;
  show("signed-in");
}

$("logout").addEventListener("click", async () => {
  await fetch("/auth/logout", { method: "POST" });
  location.reload();
});

main().catch((error) => {
  $("error").textContent = `無法載入：${error.message}`;
  show("error");
});
