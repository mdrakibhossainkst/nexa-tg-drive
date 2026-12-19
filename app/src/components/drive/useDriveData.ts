/** Loads folders and the files for the current location (folder, smart view or search). */
import { useCallback, useEffect, useRef, useState } from "react";
import {
  errText,
  fetchFiles,
  fetchFolders,
  fetchSmartView,
  searchAll,
  searchTelegram,
  SAVED_ID,
  type DriveFolder,
  type DriveItem,
  type Location,
} from "./driveApi";
import type { SearchScope } from "./filters";
import { isAndroid } from "../../lib/api-android";
import { isIOS } from "../../lib/platform-ios";
import { getFolderLock } from "../../lib/api-security";

/**
 * Mobile folder counts (owner report: every folder card showed
 * "0 items" on the phone while desktop was right). The count is
 * `folder.file_count`, which the backend computes from the local file
 * index. Desktop re-reads every folder's files from Telegram when the
 * folder list loads (`refresh_all_folders`), so its index — and counts
 * — are complete; on mobile that pass is deliberately skipped and only
 * the folder list itself is refreshed, so a folder never opened on
 * this phone has no indexed rows and counts 0 even though it holds
 * files (the same reason a secret folder made on desktop showed 0).
 * Frontend fix: after the folder list loads on a phone, walk the
 * folders once in the background through the normal per-folder list
 * call (which re-reads that folder from Telegram into the index),
 * patch each card's count as its folder lands, then re-read the
 * folder list for the authoritative counts. Sequential, at most one
 * pass per minute (the backend's own per-folder freshness window),
 * and a known locked secret folder is skipped: listing it returns
 * nothing while locked, so its count must stay whatever the index
 * already knows instead of being patched to 0.
 */
let indexPassAt = 0;
let indexPassRunning = false;
const INDEX_PASS_GAP_MS = 60_000;

export interface DriveData {
  folders: DriveFolder[];
  /** First folder-list load still running (home shows skeleton cards,
   *  so real folders never pop in and shift the grid). */
  foldersLoading: boolean;
  foldersError: string | null;
  /** Files for the location, or search results when searching all folders. */
  items: DriveItem[];
  /** First load of this location (show skeletons). */
  loading: boolean;
  /** Reloading with items on screen (show the refreshing pill). */
  refreshing: boolean;
  error: string | null;
  savedId: string;
  reload: () => Promise<void>;
  reloadFolders: () => Promise<void>;
  /** Patch items locally (optimistic updates). */
  patchItems: (fn: (items: DriveItem[]) => DriveItem[]) => void;
  /** Server-side search across all folders (Enter in the search field). */
  runGlobalSearch: (q: string) => Promise<void>;
  /** True while showing results from an all-folders search. */
  searchingAll: boolean;
}

export function useDriveData(loc: Location, query: string, scope: SearchScope, pinnedIds: string[]): DriveData {
  const [folders, setFolders] = useState<DriveFolder[]>([]);
  const [foldersLoading, setFoldersLoading] = useState(true);
  const [foldersError, setFoldersError] = useState<string | null>(null);
  const [items, setItems] = useState<DriveItem[]>([]);
  const [loading, setLoading] = useState(true);
  /** Location key whose load has finished (success or error). Until it
   *  matches the current location the UI is "loading" — derived during
   *  render, because the reload effect only runs AFTER the first render
   *  in a new folder, and that one frame used to show "This folder is
   *  empty" before the files arrived (owner iPhone test 2026-12-17). */
  const [loadedKey, setLoadedKey] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [searchItems, setSearchItems] = useState<DriveItem[] | null>(null);
  const reqId = useRef(0);
  const foldersRef = useRef(folders);
  foldersRef.current = folders;
  const pinnedRef = useRef(pinnedIds);
  pinnedRef.current = pinnedIds;
  const itemsRef = useRef(items);
  itemsRef.current = items;

  const savedId = folders.find((f) => f.kind === "saved")?.id ?? SAVED_ID;

  const reloadFolders = useCallback(async () => {
    try {
      const list = await fetchFolders();
      setFolders(list);
      setFoldersError(null);
      void indexMobileFolders(list);
    } catch (err) {
      setFoldersError(errText(err));
    } finally {
      setFoldersLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /** Background mobile count pass (see INDEX_PASS_GAP_MS note above). */
  const indexMobileFolders = useCallback(
    async (list: DriveFolder[]) => {
      if (!isAndroid && !isIOS) return;
      if (indexPassRunning || Date.now() - indexPassAt < INDEX_PASS_GAP_MS) return;
      const targets = list.filter((f) => f.kind === "saved" || f.kind === "channel");
      if (!targets.length) return;
      indexPassRunning = true;
      indexPassAt = Date.now();
      try {
        for (const f of targets) {
          // Known secret folder, locked right now: listing returns []
          // by design — never patch its count from that.
          if (getFolderLock(f.id)?.locked) continue;
          try {
            const files = await fetchFiles(f.id);
            // The lock may have been discovered while listing: then
            // an empty answer means "hidden", not "empty".
            if (files.length === 0 && getFolderLock(f.id)?.locked) continue;
            setFolders((prev) => prev.map((x) => (x.id === f.id && x.file_count !== files.length ? { ...x, file_count: files.length } : x)));
          } catch {
            /* offline / one folder failed: keep its last known count */
          }
        }
        // Authoritative counts from the now-populated index. Direct
        // fetch (not reloadFolders) so the pass cannot retrigger itself.
        const fresh = await fetchFolders().catch(() => null);
        if (fresh) setFolders(fresh);
      } finally {
        indexPassRunning = false;
      }
    },
    [],
  );

  useEffect(() => {
    void reloadFolders();
  }, [reloadFolders]);

  const locKey = loc.kind === "folder" ? `f:${loc.id}` : loc.kind === "smart" ? `s:${loc.view}` : "home";
  const lastKey = useRef<string>("");
  // Returning to a location loaded earlier still needs a fresh load
  // (items on screen belong to the location we just left), so it counts
  // as not-loaded from the very first render there.
  const [seenKey, setSeenKey] = useState(locKey);
  if (seenKey !== locKey) {
    setSeenKey(locKey);
    if (loadedKey === locKey) setLoadedKey("");
  }

  const reload = useCallback(async () => {
    const id = ++reqId.current;
    const sameLoc = lastKey.current === locKey && itemsRef.current.length > 0;
    lastKey.current = locKey;
    if (sameLoc) setRefreshing(true);
    else {
      setLoading(true);
      setItems([]);
    }
    setError(null);
    try {
      // v1.0.14: Home lists folders only — no files on the first screen.
      const list =
        loc.kind === "home"
          ? []
          : loc.kind === "folder"
            ? await fetchFiles(loc.id)
            : await fetchSmartView(loc.view, foldersRef.current, pinnedRef.current);
      if (id !== reqId.current) return;
      setItems(list);
    } catch (err) {
      if (id !== reqId.current) return;
      setError(errText(err));
    } finally {
      if (id === reqId.current) {
        setLoading(false);
        setRefreshing(false);
        setLoadedKey(locKey);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [locKey]);

  useEffect(() => {
    void reload();
  }, [reload]);

  // Smart views computed from all folders need the folder list first.
  const folderCount = folders.length;
  useEffect(() => {
    if (loc.kind === "smart" && folderCount > 0) void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [folderCount]);

  // Instant search across all folders (debounced).
  const q = query.trim();
  useEffect(() => {
    if (scope !== "all" || !q) {
      setSearchItems(null);
      return;
    }
    let alive = true;
    const t = window.setTimeout(() => {
      void searchAll(q, foldersRef.current)
        .then((r) => alive && setSearchItems(r))
        .catch(() => alive && setSearchItems([]));
    }, 180);
    return () => {
      alive = false;
      window.clearTimeout(t);
    };
  }, [q, scope]);

  const runGlobalSearch = useCallback(async (term: string) => {
    if (!term.trim()) return;
    setRefreshing(true);
    try {
      setSearchItems(await searchTelegram(term.trim(), foldersRef.current));
    } catch (err) {
      setError(errText(err));
    } finally {
      setRefreshing(false);
    }
  }, []);

  const patchItems = useCallback((fn: (items: DriveItem[]) => DriveItem[]) => {
    setItems(fn);
    setSearchItems((s) => (s ? fn(s) : s));
  }, []);

  const searchingAll = searchItems !== null;
  // All-folders search typed but its (debounced) results not in yet:
  // still loading, never an empty-results flash.
  const searchPending = scope === "all" && !!q && searchItems === null;
  // Synchronous loading for a location whose load has not finished yet
  // (see loadedKey) — covers the render before the reload effect runs.
  const locLoading = loc.kind !== "home" && loadedKey !== locKey;
  return {
    folders,
    foldersLoading,
    foldersError,
    items: searchItems ?? items,
    loading: searchingAll ? false : loading || locLoading || searchPending,
    refreshing,
    error,
    savedId,
    reload,
    reloadFolders,
    patchItems,
    runGlobalSearch,
    searchingAll,
  };
}
