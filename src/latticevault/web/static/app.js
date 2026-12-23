"use strict";

// Saved logins can contain text written by other people (through sharing), so
// this file only ever sets textContent, never innerHTML.

const $ = (selector, root = document) => root.querySelector(selector);
const app = $("#app");
const csrf = $("meta[name=csrf-token]").content;
const HIDDEN = "\u2022".repeat(12);

let entries = [];
let folders = [];
const closedFolders = new Set(); // by name, until the vault is locked
let selectedId = null;

// ---------------------------------------------------------------- talking to the server

async function api(method, path, data, expect = "json") {
  let response;
  try {
    response = await fetch(path, {
      method,
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
      body: data === undefined ? undefined : JSON.stringify(data),
    });
  } catch {
    throw new Error("Lattice Vault is not running. Start it again with: vault web");
  }
  if (response.status === 401) {
    location.assign("/login");
    return new Promise(() => {}); // the page is going away, so stop here
  }
  if (response.ok && expect === "blob") return response.blob();
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "Something went wrong.");
  return result;
}

let toastTimer;
function toast(message) {
  const box = $("#toast");
  box.textContent = message;
  if (box.matches(":popover-open")) box.hidePopover();
  box.showPopover(); // a popover appears above an open dialog
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.hidePopover(), 4000);
}

/** Run a button's action and show any problem as a message. */
function onClick(selector, action) {
  $(selector).addEventListener("click", async () => {
    try {
      await action();
    } catch (error) {
      toast(error.message);
    }
  });
}

// --------------------------------------------------------------------- list and details

const initial = (site) => ([...site][0] || "?").toUpperCase();
const selected = () => entries.find((entry) => entry.id === selectedId);

function element(tag, text = "", className = "") {
  const made = document.createElement(tag);
  made.textContent = text;
  if (className) made.className = className;
  return made;
}

function renderLogin(entry) {
  const button = element("button");
  const icon = element("span", initial(entry.site), "avatar");
  const text = element("span");
  icon.setAttribute("aria-hidden", "true");
  text.append(element("strong", entry.site), element("small", entry.username));
  button.append(icon, text);
  button.setAttribute("aria-current", String(entry.id === selectedId));
  button.addEventListener("click", () => select(entry.id));
  const item = element("li");
  item.append(button);
  return item;
}

function renderLogins(logins) {
  const list = element("ul");
  list.append(...logins.map(renderLogin));
  return list;
}

function renderFolder(name, logins, searching) {
  const box = element("div", "", "folder");
  const details = element("details");
  const summary = element("summary");
  summary.append(element("span", name, "folder-name"), element("span", String(logins.length), "count"));
  details.open = searching || !closedFolders.has(name);
  details.addEventListener("toggle", () => {
    if ($("#search").value.trim()) return; // searching opens every folder for a moment
    if (details.open) closedFolders.delete(name);
    else closedFolders.add(name);
  });
  details.append(summary, logins.length ? renderLogins(logins) : element("p", "Empty folder", "hint"));

  const add = element("button", "Add");
  add.setAttribute("aria-label", `Add login to ${name}`);
  add.addEventListener("click", () => openEntryDialog(null, "", name));
  const edit = element("button", "Edit");
  edit.setAttribute("aria-label", `Rename or delete folder ${name}`);
  edit.addEventListener("click", () => openFolderDialog(name));
  const tools = element("div", "", "folder-tools");
  tools.append(add, edit);
  box.append(details, tools);
  return box;
}

function renderList() {
  const query = $("#search").value.trim().toLowerCase();
  const visible = entries.filter((entry) =>
    [entry.site, entry.username, entry.url, entry.folder].some((text) => text.toLowerCase().includes(query)));
  const parts = [];
  for (const name of folders) {
    const logins = visible.filter((entry) => entry.folder === name);
    if (logins.length || name.toLowerCase().includes(query)) parts.push(renderFolder(name, logins, Boolean(query)));
  }
  const loose = visible.filter((entry) => !entry.folder);
  if (loose.length) {
    if (parts.length) parts.push(element("h2", "Not in a folder", "loose"));
    parts.push(renderLogins(loose));
  }
  $("#list").replaceChildren(...parts);
  $("#list-empty").hidden = parts.length > 0;
  $("#list-empty").textContent = entries.length ? "No logins match your search." : "No logins yet.";
}

function hidePassword() {
  $("#entry-password").textContent = HIDDEN;
  $("#toggle-password").textContent = "Show";
}

function renderDetail() {
  const entry = selected();
  $("#entry").hidden = !entry;
  $("#placeholder").hidden = Boolean(entry);
  hidePassword();
  if (!entry) {
    $("#placeholder-title").textContent = entries.length ? "Select a login" : "Your vault is empty";
    $("#placeholder-text").textContent = entries.length
      ? "Its details appear here."
      : "Use Add login to save your first one.";
    return;
  }
  $("#entry-icon").textContent = initial(entry.site);
  $("#entry-site").textContent = entry.site;
  $("#entry-folder").textContent = entry.folder;
  $("#entry-folder").hidden = !entry.folder;
  $("#entry-username").textContent = entry.username || "None";
  $("#copy-username").hidden = !entry.username;

  // Only web links are clickable. A "javascript:" link could run code in this page.
  const url = $("#entry-url");
  const isWeb = /^https?:\/\//i.test(entry.url);
  const shown = document.createElement(isWeb ? "a" : "span");
  shown.textContent = entry.url;
  if (isWeb) Object.assign(shown, { href: entry.url, target: "_blank", rel: "noopener noreferrer" });
  url.replaceChildren(shown);
  $("#url-row").hidden = !entry.url;

  $("#entry-notes").textContent = entry.notes;
  $("#notes-row").hidden = !entry.notes;
  $("#entry-dates").textContent = `Last changed ${new Date(entry.updated_at).toLocaleString()}`;
}

function select(id) {
  selectedId = id;
  renderList();
  renderDetail();
}

async function reload(id = selectedId) {
  ({ entries, folders } = await api("GET", "/api/entries"));
  select(entries.some((entry) => entry.id === id) ? id : null);
}

$("#search").addEventListener("input", renderList);

// In the app window, links should open in the person's normal browser instead.
$("#entry-url").addEventListener("click", (event) => {
  if (!("desktop" in app.dataset) || !event.target.closest("a")) return;
  event.preventDefault();
  api("POST", `/api/entries/${selectedId}/open`).catch((error) => toast(error.message));
});

onClick("#toggle-password", async () => {
  if ($("#toggle-password").textContent === "Hide") return hidePassword();
  const id = selectedId;
  const { password } = await api("POST", `/api/entries/${id}/password`);
  if (id !== selectedId) return;
  $("#entry-password").textContent = password || "None";
  $("#toggle-password").textContent = "Hide";
});

onClick("#copy-username", async () => {
  await navigator.clipboard.writeText(selected().username);
  toast("Username copied");
});

onClick("#copy-password", async () => {
  const seconds = Number(app.dataset.clearAfter);
  const result = await api("POST", `/api/entries/${selectedId}/copy`);
  if (!result.copied) {
    // The server has no clipboard, so the browser does it. Browsers only allow
    // this while the tab is in front, so wait for that if needed.
    await navigator.clipboard.writeText(result.password);
    clipboardNeedsClearing = true;
    setTimeout(clearClipboard, seconds * 1000);
  }
  toast(`Password copied. It will be cleared in ${seconds} seconds.`);
});

let clipboardNeedsClearing = false;

async function clearClipboard() {
  if (!clipboardNeedsClearing) return;
  try {
    await navigator.clipboard.writeText("");
    clipboardNeedsClearing = false;
  } catch {
    window.addEventListener("focus", clearClipboard, { once: true });
  }
}

// -------------------------------------------------------------------------------- dialogs

function showError(dialog, message = "") {
  const line = $(".error", dialog);
  line.textContent = message;
  line.hidden = !message;
}

function openDialog(id) {
  const dialog = $(id);
  showError(dialog);
  dialog.showModal();
  return dialog;
}

/** Connect a dialog's form to an action, and show any problem inside the dialog. */
function onSubmit(id, action) {
  const dialog = $(id);
  const form = $("form", dialog);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    showError(dialog);
    const button = event.submitter;
    if (button) button.disabled = true;
    try {
      await action(form, dialog);
    } catch (error) {
      showError(dialog, error.message);
    } finally {
      if (button) button.disabled = false;
    }
  });
  $(".close", dialog).addEventListener("click", () => dialog.close());
  // Do not leave passwords sitting in a closed form.
  dialog.addEventListener("close", () => form.reset());
}

// Add and edit
let editingId = null;

function setFormPasswordVisible(visible) {
  $("#form-password").type = visible ? "text" : "password";
  $("#form-toggle").textContent = visible ? "Hide" : "Show";
}

const folderSelect = $("#entry-dialog [name=folder]");
const NEW_FOLDER = "new"; // told apart from a folder named "new" by its position, the last one
const wantsNewFolder = () => folderSelect.selectedIndex === folderSelect.options.length - 1;

function fillFolderSelect(current) {
  folderSelect.replaceChildren(
    new Option("No folder", ""),
    ...folders.map((name) => new Option(name, name, false, name === current)),
    new Option("New folder...", NEW_FOLDER),
  );
  showNewFolderField();
}

function showNewFolderField() {
  $("#new-folder-row").hidden = !wantsNewFolder();
  $("#new-folder-row input").required = wantsNewFolder();
}
folderSelect.addEventListener("change", () => {
  showNewFolderField();
  if (wantsNewFolder()) $("#new-folder-row input").focus();
});

function openEntryDialog(entry, password = "", folder = "") {
  editingId = entry ? entry.id : null;
  const form = $("#entry-dialog form");
  for (const name of ["site", "username", "url", "notes"]) form.elements[name].value = entry ? entry[name] : "";
  form.elements.password.value = password;
  fillFolderSelect(entry ? entry.folder : folder);
  $("#length-value").value = $("#length").value;
  setFormPasswordVisible(false);
  $("#entry-dialog-title").textContent = entry ? `Edit ${entry.site}` : "Add login";
  openDialog("#entry-dialog");
}

onClick("#add", () => openEntryDialog(null));
onClick("#edit", async () => {
  const entry = selected();
  const { password } = await api("POST", `/api/entries/${entry.id}/password`);
  openEntryDialog(entry, password);
});
onClick("#form-toggle", () => setFormPasswordVisible($("#form-password").type === "password"));

async function generate() {
  try {
    const { password } = await api("POST", "/api/generate", {
      length: Number($("#length").value),
      symbols: $("#symbols").checked,
    });
    $("#form-password").value = password;
    setFormPasswordVisible(true);
  } catch (error) {
    showError($("#entry-dialog"), error.message);
  }
}
$("#form-generate").addEventListener("click", generate);
$("#length").addEventListener("input", () => { $("#length-value").value = $("#length").value; });

onSubmit("#entry-dialog", async (form, dialog) => {
  const fields = {};
  for (const name of ["site", "username", "password", "url", "notes"]) fields[name] = form.elements[name].value;
  fields.folder = wantsNewFolder() ? form.elements.new_folder.value : folderSelect.value;
  const { entry } = editingId
    ? await api("PUT", `/api/entries/${editingId}`, fields)
    : await api("POST", "/api/entries", fields);
  dialog.close();
  closedFolders.delete(entry.folder); // so that the saved login can be seen
  await reload(entry.id);
  toast("Saved");
});

// Folders
let editingFolder = null;

function openFolderDialog(name) {
  editingFolder = name;
  $("#folder-title").textContent = name === null ? "New folder" : `Edit folder ${name}`;
  $("#folder-dialog [name=name]").value = name ?? "";
  $("#folder-delete").hidden = name === null;
  $("#folder-delete-hint").hidden = name === null;
  openDialog("#folder-dialog");
}

onClick("#add-folder", () => openFolderDialog(null));
onSubmit("#folder-dialog", async (form, dialog) => {
  const name = form.elements.name.value;
  if (editingFolder === null) await api("POST", "/api/folders", { name });
  else await api("PUT", "/api/folders", { name: editingFolder, new_name: name });
  dialog.close();
  await reload();
  toast(editingFolder === null ? "Folder created" : "Folder renamed");
});
$("#folder-delete").addEventListener("click", async () => {
  const dialog = $("#folder-dialog");
  try {
    await api("DELETE", "/api/folders", { name: editingFolder });
    dialog.close();
    await reload();
    toast("Folder deleted. Its logins were kept.");
  } catch (error) {
    showError(dialog, error.message);
  }
});

// Delete
onClick("#delete", () => {
  $("#delete-title").textContent = `Delete ${selected().site}?`;
  openDialog("#delete-dialog");
});
onSubmit("#delete-dialog", async (_, dialog) => {
  await api("DELETE", `/api/entries/${selectedId}`);
  dialog.close();
  await reload();
  toast("Deleted");
});

// Share
const shareAddress = $("#share-dialog [name=address]");

function resetShare() {
  $("#share-check").hidden = true;
  $("#share-confirmed").checked = false;
  $("#share-result").hidden = true;
  $("#share-copy").hidden = true;
  $("#share-submit").hidden = false;
  $("#share-submit").disabled = true;
}

onClick("#share", () => {
  $("#share-title").textContent = `Share ${selected().site}`;
  resetShare();
  openDialog("#share-dialog");
});

shareAddress.addEventListener("input", async () => {
  resetShare();
  showError($("#share-dialog"));
  const address = shareAddress.value;
  if (!address.trim()) return;
  try {
    const { fingerprint } = await api("POST", "/api/address/check", { address });
    if (address !== shareAddress.value) return; // they kept typing
    $("#share-fingerprint").textContent = fingerprint;
    $("#share-check").hidden = false;
  } catch (error) {
    if (address === shareAddress.value) showError($("#share-dialog"), error.message);
  }
});
$("#share-confirmed").addEventListener("change", (event) => {
  $("#share-submit").disabled = !event.target.checked;
});
onSubmit("#share-dialog", async (form) => {
  const address = form.elements.address.value;
  const { shared } = await api("POST", `/api/entries/${selectedId}/share`, { address });
  $("#share-result textarea").value = shared;
  $("#share-result").hidden = false;
  $("#share-copy").hidden = false;
  $("#share-submit").hidden = true;
});
onClick("#share-copy", async () => {
  await navigator.clipboard.writeText($("#share-result textarea").value);
  toast("Encrypted text copied");
});

// Receive: the first click opens a preview, the second saves it
let previewed = null;

function resetReceive() {
  previewed = null;
  $("#receive-preview").hidden = true;
  $("#receive-submit").textContent = "Open";
}
onClick("#open-receive", () => { resetReceive(); openDialog("#receive-dialog"); });
$("#receive-dialog [name=shared]").addEventListener("input", resetReceive);
onSubmit("#receive-dialog", async (form, dialog) => {
  const shared = form.elements.shared.value;
  if (previewed !== shared) {
    const preview = await api("POST", "/api/receive", { shared });
    $("#receive-site").textContent = preview.site;
    $("#receive-username").textContent = preview.username;
    $("#receive-preview").hidden = false;
    $("#receive-submit").textContent = "Save to vault";
    previewed = shared;
    return;
  }
  const { entry } = await api("POST", "/api/receive", { shared, save: true });
  dialog.close();
  await reload(entry.id);
  toast("Saved");
});

// My address
onClick("#open-address", async () => {
  const mine = await api("GET", "/api/address");
  $("#my-address").value = mine.address;
  $("#my-fingerprint").textContent = mine.fingerprint;
  openDialog("#address-dialog");
});
onSubmit("#address-dialog", async () => {
  await navigator.clipboard.writeText($("#my-address").value);
  toast("Address copied");
});

// Backup
onClick("#open-backup", () => openDialog("#backup-dialog"));
$("#backup-note").hidden = !window.showSaveFilePicker;
onSubmit("#backup-dialog", async (form, dialog) => {
  const name = form.dataset.name;
  let file = null;
  if (window.showSaveFilePicker) {
    // Lets the person choose a folder. Has to come first, right after the click.
    try {
      file = await window.showSaveFilePicker({
        suggestedName: name,
        types: [{ description: "Lattice Vault backup", accept: { "application/octet-stream": [".lvault"] } }],
      });
    } catch (error) {
      if (error.name === "AbortError") return; // they pressed Cancel
      throw error;
    }
  }
  const blob = await api("POST", "/api/backup", undefined, "blob");
  if (file) {
    const stream = await file.createWritable();
    await stream.write(blob);
    await stream.close();
    // Read it back, because a backup that cannot be read is worse than none.
    if ((await file.getFile()).size !== blob.size) throw new Error("The backup was not saved completely. Try again.");
  } else {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
  }
  dialog.close();
  toast(file ? "Backup saved" : "Backup saved to your downloads folder");
});

// Master password
onClick("#open-settings", () => openDialog("#settings-dialog"));
onSubmit("#settings-dialog", async (form, dialog) => {
  if (form.elements.new.value !== form.elements.confirm.value) {
    throw new Error("The two new passwords are not the same.");
  }
  await api("POST", "/api/master-password", {
    current: form.elements.current.value,
    new: form.elements.new.value,
  });
  dialog.close();
  toast("Master password changed");
});

// ------------------------------------------------------------------------------ auto-lock

// The server locks by itself too. This makes the page follow, so that nothing
// stays on the screen.
const lockAfter = Number(app.dataset.lockAfter) * 1000;
let lastActive = Date.now();
let lastPing = Date.now();

for (const type of ["pointerdown", "pointermove", "keydown", "wheel"]) {
  document.addEventListener(type, () => {
    const now = Date.now();
    if (now - lastActive >= lockAfter) return; // too late, the check below locks
    lastActive = now;
    if (now - lastPing > Math.min(20000, lockAfter / 4)) {
      lastPing = now;
      api("POST", "/api/ping").catch(() => {});
    }
  }, { passive: true });
}
setInterval(() => {
  if (Date.now() - lastActive >= lockAfter) $("#lock-form").requestSubmit();
}, 1000);

// Locking leaves this page, which would cancel the timer that clears the clipboard.
$("#lock-form").addEventListener("submit", async (event) => {
  if (!clipboardNeedsClearing) return;
  event.preventDefault();
  await clearClipboard();
  event.target.submit();
});

// The Back button could otherwise bring back a saved copy of an unlocked page.
window.addEventListener("pageshow", (event) => { if (event.persisted) location.reload(); });

reload().catch((error) => toast(error.message));
