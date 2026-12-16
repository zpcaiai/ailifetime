const api = require("./api");
const session = require("./session");
const privacy = require("./privacy");
const { createSha256 } = require("./sha256");
const files = new Set();
const pendingWrites = new Set();
let epoch = 0;
let cleanupBlocked = false;
let recovered = false;
let clearing = null;

function recoverMarkedFiles() {
  if (recovered) return;
  const directory = wx.env && wx.env.USER_DATA_PATH;
  if (typeof directory !== "string" || !directory) {
    cleanupBlocked = true; throw new Error("TIMELINE_PRIVATE_CLEANUP_FAILED");
  }
  let names;
  try { names = wx.getFileSystemManager().readdirSync(directory); }
  catch { cleanupBlocked = true; throw new Error("TIMELINE_PRIVATE_CLEANUP_FAILED"); }
  if (!Array.isArray(names) || names.length > 10000 ||
      names.some(name => typeof name !== "string" || name.length > 256)) {
    cleanupBlocked = true; throw new Error("TIMELINE_PRIVATE_CLEANUP_FAILED");
  }
  for (const name of names) {
    if (/^ltm-timeline-\d{13}-[a-f0-9]{32}$/.test(name)) {
      files.add(`${directory}/${name}`); cleanupBlocked = true;
    }
  }
  recovered = true;
}

function remove(path) {
  // An absent file can still be created by a native writer with a pending callback.
  if (!files.has(path) || pendingWrites.has(path)) return Promise.resolve(false);
  return new Promise((resolve) => {
    const failed = () => { cleanupBlocked = true; resolve(false); };
    try {
      const filesystem = wx.getFileSystemManager();
      const confirm = () => {
        try {
          const slash = path.lastIndexOf('/');
          const names = filesystem.readdirSync(path.slice(0, slash));
          if (!Array.isArray(names) || names.length > 10000 ||
              names.some(name => typeof name !== 'string' || name.length > 256) ||
              names.includes(path.slice(slash + 1))) {
            failed(); return;
          }
          files.delete(path);
          if (files.size === 0) cleanupBlocked = false;
          resolve(true);
        } catch { failed(); }
      };
      // A previous unlink may have succeeded before its directory read failed.
      // Both callbacks must reconcile the observed post-image on a later retry.
      filesystem.unlink({ filePath: path, success: confirm, fail: confirm });
    } catch { failed(); }
  });
}
async function clearAll() {
  epoch++;
  if (clearing) return clearing;
  recoverMarkedFiles();
  clearing = Promise.all([...files].map(remove)).then(() => { cleanupBlocked = files.size > 0; return !cleanupBlocked; });
  try { return await clearing; } finally { clearing = null; }
}
function call(fn, input) { return new Promise((resolve, reject) => fn({ ...input, success: resolve, fail: reject })); }
function assertCurrent(snapshot, generation) {
  const current = session.requireSession();
  if (generation !== epoch || current !== snapshot || current.accessToken !== snapshot.accessToken || current.actorId !== snapshot.actorId || current.tenantId !== snapshot.tenantId) {
    throw new Error("MEDIA_REQUEST_CANCELLED");
  }
}
async function preparePrivateDirectory(activeSession) {
  let generation = epoch;
  if (clearing) await clearing;
  assertCurrent(activeSession, generation);
  recoverMarkedFiles();
  if (cleanupBlocked) {
    const cleanup = clearAll();
    generation = epoch;
    const cleaned = await cleanup;
    assertCurrent(activeSession, generation);
    if (!cleaned) throw new Error("TIMELINE_PRIVATE_CLEANUP_FAILED");
  }
  return generation;
}
async function download(node) {
  node = node && { ...node, asset: node.asset && { ...node.asset } };
  const activeSession = session.requireSession();
  const generation = await preparePrivateDirectory(activeSession);
  assertCurrent(activeSession, generation);
  if (!node || node.status !== "ready" || !node.asset || !/^\/v1\/timelines\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\/nodes\/\d{1,3}\/image$/.test(node.downloadPath) ||
      !/^[a-f0-9]{64}$/.test(node.asset.sha256) || !Number.isSafeInteger(node.asset.byteLength) || node.asset.byteLength < 1 || node.asset.byteLength > 25 * 1024 * 1024) throw new Error("TIMELINE_IMAGE_UNAVAILABLE");
  let random;
  try {
    const result = await call(wx.getRandomValues, { length: 16 });
    const size = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(result.randomValues);
    if (size !== 16) throw new Error("INVALID_RANDOM_LENGTH");
    random = new Uint8Array(result.randomValues);
  } catch { throw new Error("TIMELINE_RANDOM_UNAVAILABLE"); }
  assertCurrent(activeSession, generation);
  const directory = wx.env && wx.env.USER_DATA_PATH;
  if (typeof directory !== "string" || !directory) throw new Error("TIMELINE_PRIVATE_DIRECTORY_UNAVAILABLE");
  // Platform download-cache files cannot be unlinked in DevTools. An explicit
  // private destination gives this module ownership of its entire lifecycle.
  const path = `${directory}/ltm-timeline-${Date.now()}-${Array.from(random, value => value.toString(16).padStart(2, "0")).join("")}`;
  files.add(path);
  pendingWrites.add(path);
  try {
    let result;
    try {
      result = await call(wx.downloadFile, { url: `${api.configuration().baseUrl}${node.downloadPath}`, filePath: path, timeout: 30000,
        header: { Authorization: `Bearer ${activeSession.accessToken}`, "X-Purpose": "age_transformation" } });
    } finally {
      pendingWrites.delete(path);
    }
    assertCurrent(activeSession, generation);
    if ((result.filePath || result.tempFilePath) !== path) throw new Error("TIMELINE_DOWNLOAD_DESTINATION_MISMATCH");
    if (result.statusCode !== 200) {
      if (result.statusCode === 401) session.clear();
      throw new Error(`TIMELINE_DOWNLOAD_HTTP_${result.statusCode}`);
    }
    assertCurrent(activeSession, generation);
    const filesystem = wx.getFileSystemManager();
    const stat = await call(filesystem.stat.bind(filesystem), { path });
    assertCurrent(activeSession, generation);
    if (!stat.stats || stat.stats.size !== node.asset.byteLength) throw new Error("TIMELINE_IMAGE_SIZE_MISMATCH");
    const hash = createSha256();
    for (let position = 0; position < node.asset.byteLength;) {
      assertCurrent(activeSession, generation);
      const length = Math.min(1024 * 1024, node.asset.byteLength - position);
      const chunk = await call(filesystem.readFile.bind(filesystem), { filePath: path, position, length });
      assertCurrent(activeSession, generation);
      // Native DevTools/WeChat buffers may originate in another JS realm.
      // The intrinsic getter checks the actual binary brand, unlike instanceof
      // or a spoofable constructor name / Symbol.toStringTag.
      let bytes;
      try {
        const size = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(chunk.data);
        if (size !== length) throw new Error("INVALID_CHUNK_LENGTH");
        bytes = new Uint8Array(chunk.data);
      } catch { throw new Error("TIMELINE_IMAGE_READ_FAILED"); }
      hash.update(bytes); position += length;
    }
    if (hash.digestHex() !== node.asset.sha256) throw new Error("TIMELINE_IMAGE_DIGEST_MISMATCH");
    const info = await call(wx.getImageInfo, { src: path });
    if (info.width !== node.asset.width || info.height !== node.asset.height) throw new Error("TIMELINE_IMAGE_DIMENSIONS_MISMATCH");
    assertCurrent(activeSession, generation);
    return path;
  } catch (error) {
    if (files.has(path) && !(await remove(path))) throw new Error("TIMELINE_PRIVATE_CLEANUP_FAILED");
    throw error;
  }
}
async function save(node, signal = {cancelled: false}, onAlbumSaved) {
  const selected = node && { ...node, asset: node.asset && { ...node.asset } };
  const activeSession = session.requireSession();
  let generation = epoch;
  if (signal.cancelled) throw new Error("MEDIA_REQUEST_CANCELLED");
  await privacy.requireAuthorization();
  assertCurrent(activeSession, generation);
  if (generation !== epoch || signal.cancelled) throw new Error("MEDIA_REQUEST_CANCELLED");
  generation = await preparePrivateDirectory(activeSession);
  assertCurrent(activeSession, generation);
  if (signal.cancelled) throw new Error("MEDIA_REQUEST_CANCELLED");
  const path = await download(selected); // Reauthorize on the server for every save, never reuse a cached preview.
  try {
    assertCurrent(activeSession, generation);
    if (generation !== epoch || signal.cancelled) throw new Error("MEDIA_REQUEST_CANCELLED");
    await reauthorizeSave(selected);
    assertCurrent(activeSession, generation);
    if (signal.cancelled) throw new Error("MEDIA_REQUEST_CANCELLED");
    await call(wx.saveImageToPhotosAlbum, { filePath: path });
    // Record the confirmed native write for its login before fencing the old media task.
    if (onAlbumSaved && session.requireSession() === activeSession) onAlbumSaved();
    assertCurrent(activeSession, generation);
    if (signal.cancelled) throw new Error("MEDIA_REQUEST_CANCELLED");
  } catch (error) {
    if (/auth|permission|denied/i.test(String(error && error.errMsg))) throw new Error("ALBUM_PERMISSION_REQUIRED");
    throw error instanceof Error ? error : new Error("ALBUM_SAVE_FAILED");
  } finally { if (files.has(path) && !(await remove(path))) throw new Error("TIMELINE_PRIVATE_CLEANUP_FAILED"); }
}
async function reauthorizeSave(node) {
  const match = /^\/v1\/timelines\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/nodes\/(\d{1,3})\/image$/.exec(node.downloadPath);
  if (!match || String(Number(match[2])) !== match[2]) throw new Error("TIMELINE_SAVE_SCOPE_CHANGED");
  const envelope = await api.requestForPurpose(`/v1/timelines/${match[1]}`, "age_transformation", { method: "GET" });
  const view = envelope && envelope.data;
  if (!view || view.commandId !== match[1] || view.mediaAvailable !== true || view.reconciliationState !== "clear" ||
      !Array.isArray(view.nodes) || view.nodes.length < 1 || view.nodes.length > 101 || view.expectedCount !== view.nodes.length ||
      view.nodes.some(item => !item || typeof item !== "object" || !Number.isInteger(item.targetAge) || item.targetAge < 0 || item.targetAge > 100) ||
      new Set(view.nodes.map(item => item.targetAge)).size !== view.nodes.length) throw new Error("TIMELINE_SAVE_SCOPE_CHANGED");
  const fresh = view.nodes.find(item => item.targetAge === Number(match[2]));
  if (!fresh || fresh.status !== "ready" || fresh.downloadPath !== node.downloadPath || fresh.commandId !== node.commandId ||
      node.targetAge !== fresh.targetAge || typeof node.commandId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(node.commandId) || !fresh.asset ||
      typeof node.asset.id !== "string" || !node.asset.id || node.asset.id.length > 128 || !["image/png", "image/jpeg"].includes(node.asset.mimeType) ||
      ![node.asset.width, node.asset.height].every(size => Number.isSafeInteger(size) && size > 0) ||
      ["id", "sha256", "byteLength", "width", "height", "mimeType"].some(key => fresh.asset[key] !== node.asset[key])) {
    throw new Error("TIMELINE_SAVE_SCOPE_CHANGED");
  }
}
async function openAlbumSettings() {
  const activeSession = session.requireSession(), generation = epoch;
  if (typeof wx.openSetting !== "function") throw new Error("ALBUM_SETTINGS_UNAVAILABLE");
  const response = await call(wx.openSetting, {});
  assertCurrent(activeSession, generation);
  if (!response || !response.authSetting || typeof response.authSetting !== "object") throw new Error("ALBUM_SETTINGS_INVALID");
  return response.authSetting["scope.writePhotosAlbum"] === true;
}
module.exports = { download, save, clearAll, remove, openAlbumSettings };
