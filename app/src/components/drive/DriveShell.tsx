/**
 * The logged-in drive: state, actions and the desktop layout (§2.3–§2.8, §2.12).
 * Phones (<768px) get MobileShell with the same model (§2.15).
 */
import { isAndroid } from "../../lib/api-android";
import { isIOS } from "../../lib/platform-ios";
import { pickIosPhotos } from "../../lib/api-ios-photos";
import { listDeviceRoots, pickAndroidFolder } from "../../lib/api-sync";
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import {
  closestCenter,
  DndContext,
  DragOverlay,
  PointerSensor,
  pointerWithin,
  useSensor,
  useSensors,
  type CollisionDetection,
  type DragEndEvent,
  type DragStartEvent,
} from "@dnd-kit/core";
import { arrayMove } from "@dnd-kit/sortable";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { LogOut, Palette, Trash2 } from "lucide-react";
import { toast } from "sonner";
import type { BandwidthToday, SmartView, TransferV1 } from "../../lib/api-v1";
import { usePrefs, type FolderGroup, type SortKey } from "../../lib/prefs";
import { seedViewMode, setViewMode, useViewMode } from "../../lib/viewMode";
import { Menu, type MenuEntry } from "../../ui/primitives";
import { FileTypeIcon } from "../../ui/FileTypeIcon";
// v1.0.5 startup: viewers, archive browser and the Library hub load on first use (own chunks), not before the drive can paint.
const PreviewModal = lazy(() => import("../PreviewModal"));
const ArchiveViewer = lazy(() => import("../archive/ArchiveViewer"));
const LibraryHub = lazy(() => import("../library/LibraryHub").then((m) => ({ default: m.LibraryHub })));
// v1.0.11 perf: rarely used dialogs load on first use (ShareDialog carries
// the QR-code library), keeping them out of the startup bundle; the chunks
// are warmed in the background after the first paint (see warmDialogs).
const loadShare = () => import("./dialogs/ShareDialog");
const loadRemote = () => import("./dialogs/RemoteUploadDialog");
const loadPublic = () => import("./dialogs/MakePublicDialog");
const ShareDialog = lazy(() => loadShare().then((m) => ({ default: m.ShareDialog })));
const RemoteUploadDialog = lazy(() => loadRemote().then((m) => ({ default: m.RemoteUploadDialog })));
const MakePublicDialog = lazy(() => loadPublic().then((m) => ({ default: m.MakePublicDialog })));
let dialogsWarmed = false;
function warmDialogs() {
  if (dialogsWarmed) return;
  dialogsWarmed = true;
  const run = () => void Promise.all([loadShare(), loadRemote(), loadPublic()]).catch(() => {});
  const w = window as Window & { requestIdleCallback?: (cb: () => void, o?: { timeout: number }) => number };
  setTimeout(() => (w.requestIdleCallback ? w.requestIdleCallback(run, { timeout: 4000 }) : run()), 2500);
}
/** Mounts its (lazy) child the first time `when` is true and keeps it mounted, so close animations still play. */
function Latch({ when, children }: { when: boolean; children: ReactNode }) {
  const [on, setOn] = useState(when);
  if (when && !on) setOn(true);
  return on ? <Suspense fallback={null}>{children}</Suspense> : null;
}
const CollectionsTagsDialog = lazy(() => import("../library/CollectionsTagsDialog").then((m) => ({ default: m.CollectionsTagsDialog })));
import { buildFileMenu, type FileMenuActions } from "./ContextMenu";
import {
  copyItems,
  copyText,
  deleteItems,
  downloadItems,
  errText,
  isMissingCommand,
  moveItems,
  recordOpen,
  requireV1,
  syncAll,
  telegramLink,
  toggleFavorites,
  togglePinBackend,
  uploadPaths,
  v0,
  v1,
  type DriveFolder,
  type DriveItem,
  type Location,
} from "./driveApi";
import { ConfirmDialog } from "./dialogs/ConfirmDialog";
import { CreateFolderDialog } from "./dialogs/CreateFolderDialog";
import { MoveDialog } from "./dialogs/MoveDialog";
import { RenameDialog } from "./dialogs/RenameDialog";
import { DropOverlay, useOsFileDrop } from "./DropOverlay";
import { EmptyFiltered, EmptyFolder, EmptySearch, EmptySmart } from "./EmptyState";
import type { CardHandlers } from "./FileCard";
import { FileGrid } from "./FileGrid";
import { FileList } from "./FileList";
import { applyFilters, filtersActive, NO_FILTERS, sortItems, type Filters, type SearchScope } from "./filters";
import { FolderHeader } from "./FolderHeader";
import { SubfolderBar, parentOf, useSubfolders, type SubfolderItem, type Subfolders } from "./subfolders";
import type { GroupFilter } from "./GroupsRow";
import { useIsDesktop } from "./hooks";
import { MobileShell } from "./MobileShell";
import { SelectionBar } from "./SelectionBar";
import { INSIGHT_VIEWS, Sidebar, SMART_VIEWS, type FolderActions, type LibraryLink } from "./Sidebar";
import type { LibraryTab } from "../library/LibraryHub";
import { relevantTransfers } from "../shell/TransfersFloat";
import { useSectionEnter } from "../shell/useSectionEnter"; // v3.1.0 (W2): section/folder transition
import { TopBar } from "./TopBar";
import { useDriveData } from "./useDriveData";
import { useSelection, type Selection } from "./useSelection";
import { useShortcuts } from "./useShortcuts";
import { uploadWithProtection } from "../dialogs/EncryptUploadDialog";
import { resolvePickedPaths } from "../../lib/api-android";
import { prepareUploadThumbnails } from "../../lib/docThumbs";
import { chooseUploadMode, useCrypto } from "../../lib/api-crypto";
// v1.0.14 (SECURITY): locked folders
import { checkFolderLock, getFileLock, getFolderLock, relockAllUnlockedFolders, relockFolderNow, securityApi, setFolderLock, useSecurity } from "../../lib/api-security";
import { FileLockDialog, FolderLockDialog, LockedFolderPanel } from "../security/SecurityUI";
import { displayName, isProtectedName } from "../../lib/api-crypto";
import { useSwipeNav } from "../../lib/useSwipeNav"; // v2.0.1 (item 12): trackpad swipe back/forward
import { emptyNavStacks, navBack, navForward, navPrune, navPush, type NavEntry, type NavStacks } from "../../lib/navHistory"; // v2.6.0 (items 4+6)
import { folderFileIds } from "../../lib/api-polish";
import { t } from "../../lib/i18n";
import { takeWidgetAction } from "../../lib/api-widget";
// v1.0.14 DRIVE: all-folders home, folder colour/icon, Recycle Bin, music player.
import { AllFoldersHome } from "./home/AllFoldersHome";
import { FolderCustomizeDialog } from "./dialogs/FolderCustomizeDialog";
import { folderMenuEntries } from "./Sidebar";
import { useFolderLooks } from "../../lib/folderLook";
import { binDelete, binDeleteFolder } from "../../lib/api-drive14";
import { MiniPlayer, playQueue } from "../music/musicPlayer";

export interface DriveShellProps {
  theme: "light" | "dark";
  onToggleTheme: () => void;
  onOpenSettings: () => void;
  onOpenShortcuts: () => void;
  onOpenHelp: () => void;
  /** Sign out (after the user confirmed). */
  onSignOut: () => Promise<void> | void;
  /** v3.0.0 (W2): profile-menu "Add account" + active-account-changed reset. */
  onAddAccount?: () => void;
  onAccountChanged?: () => void;
  transfers: TransferV1[];
  /** A transfer was queued: refresh the list and show the panel. */
  onTransfersQueued: () => void;
  /** Increments whenever an upload finishes, so the file list reloads. */
  filesVersion: number;
  /** Update banner etc. shown at the top of the content area. */
  banner?: ReactNode;
  /** Mobile Transfers tab content. */
  transfersPage: ReactNode;
  /** Mobile Settings tab content (inline settings); when absent the tab opens the modal. */
  settingsPage?: ReactNode;
  /** v1.0.6 desktop: open Settings on a given tab (sidebar "Shared links" → Sharing). */
  onOpenSettingsTab?: (tab: "sharing") => void;
  /** v1.0.6 desktop: floating transfers card state (top-bar indicator toggles it). */
  transfersOpen?: boolean;
  onToggleTransfers?: () => void;
}

type DialogState =
  | null
  | { type: "create"; secret?: boolean }
  | { type: "create-subfolder" }
  | { type: "delete-subfolder"; sub: SubfolderItem }
  | { type: "rename-file"; item: DriveItem }
  | { type: "rename-folder"; folder: DriveFolder }
  | { type: "move"; items: DriveItem[] }
  | { type: "copy"; items: DriveItem[] }
  | { type: "delete"; items: DriveItem[] }
  | { type: "delete-folder"; folder: DriveFolder }
  | { type: "remote" }
  | { type: "share"; items: DriveItem[] }
  | { type: "public"; folder: DriveFolder }
  | { type: "logout" };

/** Everything the desktop and mobile layouts need. */
export interface DriveModel {
  loc: Location;
  navigate: (l: Location) => void;
  /** v2.6.0 (items 4+6): one step back through the unified history (sub-folder steps included); closes the Library hub first when it is open. Returns false when there is nowhere to go back to. Shared by the desktop Back button, trackpad swipe and mobile Android Back. */
  goBack: () => boolean;
  title: string;
  folders: DriveFolder[];
  channels: DriveFolder[];
  savedId: string;
  currentFolderId: string;
  visible: DriveItem[];
  /** v1.0.14 (SYNC): sub-folders of the open folder. */
  sub: Subfolders;
  data: ReturnType<typeof useDriveData>;
  selection: Selection;
  selectedItems: DriveItem[];
  query: string;
  setQuery: (q: string) => void;
  scope: SearchScope;
  setScope: (s: SearchScope) => void;
  filters: Filters;
  setFilters: (f: Filters) => void;
  pinnedSet: Set<string>;
  handlers: CardHandlers;
  menuFor: (items: DriveItem[]) => MenuEntry[];
  actions: FileMenuActions;
  folderActions: FolderActions;
  uploadFiles: () => void;
  uploadFolder: () => void;
  /** v2.6.0 (item 7a): iPhone/iPad Photos picker (entry shown on iOS only). */
  uploadPhotos: () => void;
  openRemote: () => void;
  openCreate: (secret?: boolean) => void;
  /** Open Settings, locking any open secret folder first. */
  openSettings: () => void;
  /** Lock every open secret folder (leaving the drive view). */
  relockFolders: () => void;
  sync: () => void;
  syncing: boolean;
  logout: () => void;
  connected: boolean | null;
  bandwidth: { used: number } | null;
  groups: FolderGroup[];
  activeGroup: GroupFilter;
  setActiveGroup: (g: GroupFilter) => void;
  setGroups: (g: FolderGroup[]) => void;
  /** Groups row collapsed (eye icon); saved in prefs, shared by desktop + mobile. */
  hideGroups: boolean;
  toggleHideGroups: () => void;
  content: ReactNode;
  props: DriveShellProps;
  /** Library hub ("Your library"), shared by desktop and mobile. */
  libraryOpen: boolean;
  setLibraryOpen: (open: boolean) => void;
  libraryNode: ReactNode;
  /** Open a file in the viewer with its own prev/next list (Continue watching). */
  openWithList: (item: DriveItem, list: DriveItem[]) => void;
  /** True while a preview/player is open (mobile reloads bookmarks after it closes). */
  previewOpen: boolean;
  /** v1.0.15: open the Library hub on a tab (Recycle Bin, hub, storage). */
  openLibraryLink: (l: LibraryLink) => void;
  /** v1.0.15: sub-folder actions (mobile tiles / logo panel use these). */
  openCreateSubfolder: () => void;
  deleteSubfolder: (s: SubfolderItem) => void;
  customizeSubfolder: (s: SubfolderItem) => void;
}

function orderChannels(channels: DriveFolder[], order: string[]): DriveFolder[] {
  const pos = new Map(order.map((id, i) => [id, i]));
  return [...channels].sort((a, b) => (pos.get(a.id) ?? 1e9) - (pos.get(b.id) ?? 1e9) || a.title.localeCompare(b.title));
}

function sameLoc(a: Location, b: Location): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "folder" && b.kind === "folder") return a.id === b.id;
  if (a.kind === "smart" && b.kind === "smart") return a.view === b.view;
  return true;
}

/** What the Customize panel is open for: a home folder, or a sub-folder inside one. */
type LookTarget =
  | { kind: "folder"; folder: DriveFolder }
  | { kind: "sub"; folderId: string; path: string; name: string; count: number };

export default function DriveShell(props: DriveShellProps) {
  useEffect(warmDialogs, []);
  const { prefs, setPrefs, loaded: prefsLoaded } = usePrefs();
  const isDesktop = useIsDesktop();
  // v3.2.0: ONE Grid/List choice for everything (home, smart folders,
  // Recent, Search, in-folder) on every device — lib/viewMode store,
  // default Grid, remembered. Seed once from the old per-device prefs
  // (desktop viewMode / phone mobileFileView), then mirror every change
  // back into prefs so no other reader sees a stale value.
  const [viewMode] = useViewMode();
  useEffect(() => {
    if (prefsLoaded) seedViewMode(isDesktop ? prefs.viewMode : prefs.mobileFileView);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [prefsLoaded]);
  useEffect(() => {
    if (prefsLoaded && (prefs.viewMode !== viewMode || prefs.mobileFileView !== viewMode)) {
      setPrefs({ viewMode, mobileFileView: viewMode });
    }
  }, [prefsLoaded, prefs.viewMode, prefs.mobileFileView, viewMode, setPrefs]);
  // v1.0.14: start on all folders, never inside Saved Messages (privacy).
  const [loc, setLoc] = useState<Location>({ kind: "home" });
  const locRef = useRef(loc);
  locRef.current = loc;
  // v2.6.0 (items 4+6): Back / Forward history (desktop TopBar buttons,
  // trackpad swipe, Backspace, mobile Android Back). One entry is a
  // full place — top-level location + sub-folder path inside it — so
  // sub-folder moves are history steps too. Before, only the location
  // was stored and sub-folder moves bypassed the stacks: Back out of a
  // sub-folder created no forward entry (Forward stayed dead), and
  // opening a sub-folder left a stale forward entry behind. The ref
  // mirrors the state and is updated synchronously, so rapid clicks,
  // Backspace key-repeat or a swipe right after a click always act on
  // the current stacks, never a stale render closure.
  const [navStacks, setNavStacks] = useState<NavStacks<Location>>(emptyNavStacks);
  const navStacksRef = useRef(navStacks);
  const applyNavStacks = useCallback((next: NavStacks<Location>) => {
    navStacksRef.current = next;
    setNavStacks(next);
  }, []);
  // Current sub-folder path, mirrored for the history callbacks (the
  // sub-folders hook itself is created further down).
  const subPathRef = useRef("");
  const subSetPathRef = useRef<(p: string) => void>(() => undefined);
  // Sub-folder path to restore once `loc` has changed (useSubfolders
  // resets the path to "" whenever the folder changes; the effect
  // below runs after that reset and puts the entry's path back).
  const pendingSubRef = useRef<string | null>(null);
  const libraryOpenRef = useRef(false);
  const currentEntry = useCallback((): NavEntry<Location> => ({ loc: locRef.current, sub: subPathRef.current }), []);
  const sameEntry = useCallback(
    (a: NavEntry<Location>, b: NavEntry<Location>) => sameLoc(a.loc, b.loc) && a.sub === b.sub,
    [],
  );
  const [lookFor, setLookFor] = useState<LookTarget | null>(null);
  const [subCtx, setSubCtx] = useState<{ anchor: { x: number; y: number }; sub: SubfolderItem } | null>(null);
  const folderLooks = useFolderLooks();
  const [query, setQuery] = useState("");
  const [scope, setScope] = useState<SearchScope>("folder");
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [activeGroup, setActiveGroup] = useState<GroupFilter>("all");
  const [dialog, setDialog] = useState<DialogState>(null);
  const [ctx, setCtx] = useState<{ anchor: { x: number; y: number }; items: DriveItem[] } | null>(null);
  const [preview, setPreview] = useState<DriveItem | null>(null);
  // Library agent: hub panel, archive viewer, "Collections & tags…", preview list from the hub.
  const [libraryOpen, setLibraryOpen] = useState(false);
  // v1.0.6: sidebar LIBRARY links open the hub on a given tab (Recently removed → Cleanup).
  const [libraryTab, setLibraryTab] = useState<LibraryTab>("search");
  const [libLink, setLibLink] = useState<LibraryLink | null>(null);
  const [archive, setArchive] = useState<DriveItem | null>(null);
  const [tagIds, setTagIds] = useState<string[] | null>(null);
  const [libVersion, setLibVersion] = useState(0);
  const [previewOverride, setPreviewOverride] = useState<DriveItem[] | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [connected, setConnected] = useState<boolean | null>(null);
  const [bandwidthV1, setBandwidthV1] = useState<BandwidthToday | null | "missing">(null);
  const [dragInfo, setDragInfo] = useState<{ name: string; count: number; kind: DriveItem["kind"] } | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  // Searching from Home searches every folder.
  const data = useDriveData(loc, query, loc.kind === "home" ? "all" : scope, prefs.pinned);
  const { folders, savedId } = data;

  // The first folder list tells us the real Saved Messages id.
  useEffect(() => {
    if (loc.kind === "folder" && loc.id === "saved" && savedId !== "saved") setLoc({ kind: "folder", id: savedId });
  }, [savedId, loc]);

  // Reload the file list when an upload finishes.
  const firstVersion = useRef(props.filesVersion);
  useEffect(() => {
    if (props.filesVersion === firstVersion.current) return;
    void data.reload();
    void data.reloadFolders();
    setLibVersion((v) => v + 1);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.filesVersion]);

  const navigate = useCallback(
    (l: Location) => {
      const cur = currentEntry();
      // Navigating to the place already shown is not a history step;
      // navigating to the same folder from inside a sub-folder IS one
      // (it lands on the folder root, and Back returns to the sub-folder).
      if (!sameEntry(cur, { loc: l, sub: "" })) {
        applyNavStacks(navPush(navStacksRef.current, cur, sameEntry));
      }
      // Only a folder change needs the pending restore (useSubfolders
      // resets the path then); otherwise the direct setPath below is
      // final and a stale pending value must not fire on a later move.
      pendingSubRef.current =
        l.kind === "folder" && !(cur.loc.kind === "folder" && cur.loc.id === l.id) ? "" : null;
      locRef.current = l;
      subPathRef.current = "";
      subSetPathRef.current("");
      setLoc(l);
      setQuery("");
      setCtx(null);
      setSubCtx(null);
      setLibraryOpen(false);
    },
    [applyNavStacks, currentEntry, sameEntry],
  );

  /* ------------------------------------------------ folders + groups */
  const allChannels = useMemo(() => orderChannels(folders.filter((f) => f.kind === "channel"), prefs.folderOrder), [folders, prefs.folderOrder]);
  const channels = useMemo(() => {
    if (activeGroup === "all") return allChannels;
    if (activeGroup === "unassigned") {
      const assigned = new Set(prefs.groups.flatMap((g) => g.folderIds));
      return allChannels.filter((f) => !assigned.has(f.id));
    }
    const g = prefs.groups.find((x) => x.id === activeGroup);
    return g ? allChannels.filter((f) => g.folderIds.includes(f.id)) : allChannels;
  }, [allChannels, activeGroup, prefs.groups]);

  // Hiding the groups row also drops the group filter, so the folder list is never filtered by a chip you cannot see.
  const toggleHideGroups = useCallback(() => {
    const next = !prefs.hideGroups;
    setPrefs({ hideGroups: next });
    if (next) setActiveGroup("all");
  }, [prefs.hideGroups, setPrefs]);

  const folderById = useCallback((id: string) => folders.find((f) => f.id === id), [folders]);
  const currentFolderId = loc.kind === "folder" ? loc.id : savedId;
  const smartLabel = (v: SmartView) =>
    isDesktop && v === "recents" ? t("drive.shell.recent") : isDesktop && v === "favorites" ? t("drive.shell.starred") : [...SMART_VIEWS, ...INSIGHT_VIEWS].find((s) => s.view === v)?.label ?? v;
  const folderTitle = (id: string) => (id === savedId || id === "saved" ? t("common.savedMessages") : folderById(id)?.title ?? t("drive.shell.folder"));
  const title = loc.kind === "folder" ? folderTitle(loc.id) : loc.kind === "smart" ? smartLabel(loc.view) : t("common.allFolders");

  /* ------------------------------------------------ visible items */
  const pinnedSet = useMemo(() => new Set(prefs.pinned), [prefs.pinned]);
  const isPinned = useCallback((it: DriveItem) => it.pinned || pinnedSet.has(it.id), [pinnedSet]);
  const cryptoState = useCrypto(); // Locked/Unlocked filter follows the vault
  // v1.0.14 (SECURITY): files of a locked folder never show (search, smart views).
  const security = useSecurity();
  const lockedIds = useMemo(() => new Set(Object.values(security.folders).filter((f) => f.locked).map((f) => f.folderId)), [security.folders]);
  const [lockFor, setLockFor] = useState<DriveFolder | null>(null);
  // v2.0.1 (item 13): per-file password lock dialog target.
  const [fileLockFor, setFileLockFor] = useState<DriveItem | null>(null);
  useEffect(() => {
    // Entering a folder always re-asks: a lock made / changed on
    // another device must prompt here, never open as a plain folder.
    if (loc.kind === "folder") checkFolderLock(loc.id, true);
  }, [loc]);
  // Same account, another device: a folder locked there must show its
  // lock badge/menu here too, not only after entering it. Re-asked on
  // every folder-list reload (live sync, foreground, upload finish);
  // checkFolderLock throttles per folder, so this stays cheap.
  useEffect(() => {
    if (loc.kind !== "home") return;
    for (const f of channels) checkFolderLock(f.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loc.kind, folders]);
  // Tapping a secret folder prompts for its password at once (the
  // locked panel behind the dialog is the cancel state). If the lock
  // is only discovered after the tap (first check still in flight),
  // the prompt opens as soon as the lock state lands.
  const promptFolderRef = useRef<string | null>(null);
  const openFolder = useCallback(
    (id: string) => {
      const knownLocked = !!getFolderLock(id)?.locked;
      // Unknown yet: remember the tap so the prompt opens the moment
      // a lock from another device is discovered (effect below).
      promptFolderRef.current = knownLocked ? null : id;
      checkFolderLock(id, true);
      navigate({ kind: "folder", id });
      if (knownLocked) {
        const f = folders.find((x) => x.id === id);
        if (f) setLockFor(f);
        promptFolderRef.current = null;
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [navigate, folders],
  );
  useEffect(() => {
    const id = promptFolderRef.current;
    if (!id) return;
    if (!(loc.kind === "folder" && loc.id === id)) {
      promptFolderRef.current = null;
      return;
    }
    if (security.folders[id]?.locked) {
      promptFolderRef.current = null;
      const f = folders.find((x) => x.id === id);
      if (f) setLockFor(f);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loc, security.folders]);
  // Just unlocked: load the folder's files (the list was empty while
  // locked) and the folder counts (a secret folder from another
  // device counted 0 until its files were indexed here).
  const curLocked = loc.kind === "folder" ? security.folders[loc.id]?.locked : undefined;
  const prevLocked = useRef(curLocked);
  useEffect(() => {
    if (prevLocked.current === true && curLocked === false) {
      // Files first (that listing indexes them), then counts.
      void data.reload().then(() => data.reloadFolders());
    }
    prevLocked.current = curLocked;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [curLocked]);
  // Secret folders: the password is asked on EVERY entry. Leaving a
  // folder (Home, a smart view, another folder, Back/Forward) locks it
  // again at once, and entering a folder that somehow stands unlocked
  // from outside (menu unlock, deep link) locks it first so the panel
  // asks. The one exception is the folder just created as secret: its
  // password was set a moment ago in the create dialog.
  const secretEntryRef = useRef<string | null>(null);
  // A secret folder whose creation succeeded but locking failed: a
  // retry in the same dialog locks that folder instead of making a
  // second one with the same name.
  const createdSecretRef = useRef<{ title: string; id: string } | null>(null);
  const prevLocRef = useRef<Location>(loc);
  useEffect(() => {
    const prev = prevLocRef.current;
    prevLocRef.current = loc;
    if (prev.kind === "folder" && prev.id !== "saved" && !(loc.kind === "folder" && loc.id === prev.id)) {
      relockFolderNow(prev.id);
    }
    if (loc.kind === "folder" && !(prev.kind === "folder" && prev.id === loc.id)) {
      if (secretEntryRef.current === loc.id) {
        secretEntryRef.current = null;
      } else {
        const info = getFolderLock(loc.id);
        if (info && !info.locked) relockFolderNow(loc.id);
      }
    }
  }, [loc]);
  // Opening the Library hub is navigation away from the folder too.
  useEffect(() => {
    if (libraryOpen) relockAllUnlockedFolders();
  }, [libraryOpen]);
  // Sign-out / account switch unmounts the shell: nothing stays open.
  useEffect(() => () => relockAllUnlockedFolders(), []);
  const openSettings = useCallback(() => {
    relockAllUnlockedFolders();
    props.onOpenSettings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.onOpenSettings]);
  // v1.0.14 (SYNC): sub-folders of the open folder (search still covers all of them).
  const sub = useSubfolders(loc.kind === "folder" && !data.searchingAll ? loc.id : null, data.items);
  // v2.6.0 (items 4+6): one history for every way of moving — folder
  // clicks, sub-folder tiles, breadcrumbs, Back/Forward buttons,
  // trackpad swipe, Backspace and mobile Android Back all push/pop
  // the same entries, so the buttons' enabled state always matches
  // what Back/Forward will actually do.
  subSetPathRef.current = sub.setPath;
  useEffect(() => {
    subPathRef.current = sub.path;
  }, [sub.path]);
  useEffect(() => {
    libraryOpenRef.current = libraryOpen;
  }, [libraryOpen]);
  // Restore a history entry's sub-folder path after a location change.
  // Declared after useSubfolders, so this runs after its path reset.
  useEffect(() => {
    if (pendingSubRef.current === null) return;
    const p = pendingSubRef.current;
    pendingSubRef.current = null;
    subPathRef.current = p;
    sub.setPath(p);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loc]);

  const applyEntry = useCallback((entry: NavEntry<Location>) => {
    const cur = locRef.current;
    pendingSubRef.current =
      entry.loc.kind === "folder" && !(cur.kind === "folder" && cur.id === entry.loc.id) ? entry.sub : null;
    locRef.current = entry.loc;
    subPathRef.current = entry.sub;
    subSetPathRef.current(entry.sub);
    setLoc(entry.loc);
    setQuery("");
    setCtx(null);
    setSubCtx(null);
    setLibraryOpen(false);
  }, []);

  const goBack = useCallback((): boolean => {
    // The Library hub covers the drive; Back first just closes it
    // (before, with a sub-folder open, Back silently changed the path
    // behind the hub and looked dead).
    if (libraryOpenRef.current) {
      setLibraryOpen(false);
      return true;
    }
    const { stacks, target } = navBack(navStacksRef.current, currentEntry());
    if (!target) return false;
    applyNavStacks(stacks);
    applyEntry(target);
    return true;
  }, [applyEntry, applyNavStacks, currentEntry]);

  const goForward = useCallback(() => {
    const { stacks, target } = navForward(navStacksRef.current, currentEntry());
    if (!target) return;
    applyNavStacks(stacks);
    applyEntry(target);
  }, [applyEntry, applyNavStacks, currentEntry]);

  /** Open a sub-folder (tile, breadcrumb, newly created): a history step. */
  const openSubPath = useCallback(
    (path: string) => {
      if (path === subPathRef.current) return;
      applyNavStacks(navPush(navStacksRef.current, currentEntry(), sameEntry));
      subPathRef.current = path;
      sub.setPath(path);
      setCtx(null);
      setSubCtx(null);
    },
    [applyNavStacks, currentEntry, sameEntry, sub],
  );
  // The sub-folders object handed to the layouts: same data, but its
  // setPath is the history-aware one, so mobile tiles/breadcrumbs get
  // the same Back/Forward behaviour without mobile code changes.
  const subNav: Subfolders = { ...sub, setPath: openSubPath };

  // v2.0.1 (item 12) + v2.6.0 (item 4): two-finger trackpad /
  // horizontal-wheel swipe navigates back/forward (desktop <main>
  // only, and not while a preview/dialog/menu covers the drive).
  const mainRef = useRef<HTMLElement | null>(null);
  useSwipeNav(mainRef, {
    onBack: () => void goBack(),
    onForward: goForward,
    enabled: isDesktop && !preview && !dialog && !archive && !ctx && !subCtx && !lookFor && !lockFor && !fileLockFor && !tagIds,
  });
  const visible = useMemo(
    () => {
      const base = lockedIds.size ? data.items.filter((it) => !it.folder_id || !lockedIds.has(it.folder_id)) : data.items;
      return sortItems(applyFilters(query.trim() ? base : sub.filter(base), query, filters), prefs.sortKey, prefs.sortAsc);
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [data.items, query, filters, prefs.sortKey, prefs.sortAsc, cryptoState, lockedIds, sub.filter],
  );
  const visibleRef = useRef(visible);
  visibleRef.current = visible;
  const selection = useSelection(useMemo(() => visible.map((v) => v.id), [visible]));
  const selectedItems = useMemo(() => visible.filter((v) => selection.ids.has(v.id)), [visible, selection.ids]);
  // v2.0.1 (item 10): marquee drag-select feeds the same selection —
  // plain drag replaces it, Ctrl/Cmd-drag adds to it.
  const onMarqueeSelect = useCallback(
    (ids: string[], additive: boolean) => {
      if (additive) selection.set([...selection.ids, ...ids]);
      else selection.set(ids);
    },
    [selection],
  );

  useEffect(() => {
    selection.clear();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loc]);

  /* ------------------------------------------------ connection + bandwidth */
  useEffect(() => {
    let alive = true;
    let missing = false;
    const tick = async () => {
      if (missing) return;
      try {
        const s = await v1.getConnectionStatus();
        if (alive) setConnected(s.connected);
      } catch (err) {
        if (isMissingCommand(err)) missing = true;
        else if (alive) setConnected(false);
      }
    };
    void tick();
    const tt = window.setInterval(() => void tick(), 30_000);
    return () => {
      alive = false;
      window.clearInterval(tt);
    };
  }, []);
  const connectedShown = connected ?? (data.foldersError ? false : folders.length > 0 ? true : null);

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const b = await v1.getBandwidthToday();
        if (alive) setBandwidthV1(b);
      } catch (err) {
        if (alive && isMissingCommand(err)) setBandwidthV1("missing");
      }
    };
    void tick();
    const tt = window.setInterval(() => void tick(), 60_000);
    return () => {
      alive = false;
      window.clearInterval(tt);
    };
  }, []);
  const bandwidth = useMemo(() => {
    // v1.0.14: no weekly quota any more — Nexa is unlimited; only today's total is shown.
    if (bandwidthV1 && bandwidthV1 !== "missing") return { used: bandwidthV1.used_bytes };
    // Old backend: estimate from today's finished transfers.
    const start = new Date();
    start.setHours(0, 0, 0, 0);
    const since = start.getTime() / 1000;
    const used = props.transfers
      .filter((tt) => (tt.status === "done" || tt.status === "active") && (tt.created_at === 0 || tt.created_at >= since))
      .reduce((s, tt) => s + (tt.status === "done" ? tt.size : tt.bytes_done), 0);
    return { used };
  }, [bandwidthV1, props.transfers]);

  /* ------------------------------------------------ file actions */
  const queued = props.onTransfersQueued;

  const doUpload = useCallback(
    async (picked: string[], folderId?: string) => {
      if (picked.length === 0) return;
      // v3.0.0 upload destination: from Home/Drive (outside any folder)
      // uploads go to Telegram Saved Messages; inside a folder they go
      // to that folder, and inside a sub-folder to that sub-folder.
      const target = folderId ?? (loc.kind === "folder" ? loc.id : savedId);
      const subdir = folderId === undefined && loc.kind === "folder" ? sub.path : "";
      try {
        const resolved = await resolvePickedPaths(picked);
        for (const e of resolved.errors) toast.error(e);
        const paths = resolved.paths;
        if (paths.length === 0) return;
        // v1.0.3: PDF/AI page 1 + video frame thumbnails (standard uploads only — encrypted ones never get one).
        const r = await uploadWithProtection(paths, target, async () => {
          await prepareUploadThumbnails(paths);
          return uploadPaths(paths, target, subdir);
        });
        if (!r) return; // cancelled in the encryption choice dialog
        if (r.queued === 0) {
          toast.error(t("drive.shell.nothingWasUploadedTheSelected"));
          return;
        }
        toast.success(t("drive.shell.uploadingTo", { count: r.queued, folderTitle: folderTitle(r.savedOnly ? savedId : target) }));
        if (r.savedOnly) toast.message(t("drive.shell.thisBuildUploadsToSaved"));
        queued();
      } catch (err) {
        toast.error(t("drive.shell.uploadFailed", { errText: errText(err) }));
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [loc, savedId, queued, folders, sub.path],
  );

  const uploadFiles = useCallback(async () => {
    try {
      const picked = await openDialog({ multiple: true, title: t("drive.shell.chooseFilesToUpload") });
      if (!picked) return;
      await doUpload(Array.isArray(picked) ? picked : [picked]);
    } catch (err) {
      toast.error(errText(err));
    }
  }, [doUpload]);

  // v2.6.0 (item 7a): iPhone/iPad Photos library. The file dialog above
  // opens Files only on iOS, so Photos gets its own picker (Apple's
  // PHPicker via nexa_ios_pick_photos) and its own menu entry.
  const uploadPhotos = useCallback(async () => {
    try {
      const picked = await pickIosPhotos();
      if (picked.length === 0) return;
      await doUpload(picked);
    } catch (err) {
      toast.error(errText(err));
    }
  }, [doUpload]);

  // v1.0.11 Android widget: its Upload button opens the app; once the folder
  // list is loaded, open the normal file picker (→ usual upload queue).
  const uploadFilesRef = useRef(uploadFiles);
  uploadFilesRef.current = uploadFiles;
  const foldersReady = folders.length > 0;
  useEffect(() => {
    if (!isAndroid || !foldersReady) return;
    let busy = false;
    const check = async () => {
      if (busy || document.visibilityState !== "visible") return;
      busy = true;
      try {
        const a = await takeWidgetAction();
        if (a.upload) void uploadFilesRef.current();
      } catch {
        /* widget bridge not ready — next resume */
      } finally {
        busy = false;
      }
    };
    void check();
    document.addEventListener("visibilitychange", check);
    window.addEventListener("focus", check);
    return () => {
      document.removeEventListener("visibilitychange", check);
      window.removeEventListener("focus", check);
    };
  }, [foldersReady]);

  const uploadFolder = useCallback(async () => {
    try {
      // v1.0.14 (SYNC): Android picks with the system folder picker (content://);
      // iPhone uploads the app's own folder in Files (On My iPhone › Nexa TG Drive),
      // the only folder iOS lets the app read as a whole. Sub-folders keep their structure.
      let picked: string | null = null;
      if (isAndroid) {
        picked = (await pickAndroidFolder())?.uri ?? null;
      } else if (isIOS) {
        picked = (await listDeviceRoots()).find((r) => r.kind === "documents")?.path ?? null;
        if (picked) toast.message(t("freeSpace.iosUploadFolderNote"));
      } else {
        const p = await openDialog({ directory: true, multiple: false, title: t("drive.shell.chooseAFolderToUpload") });
        picked = typeof p === "string" ? p : null;
      }
      if (!picked) return;
      // v3.0.0: same destination rule as Upload file — Home → Saved
      // Messages, folder/sub-folder → that folder/sub-folder.
      const target = loc.kind === "folder" ? loc.id : savedId;
      const subdir = loc.kind === "folder" ? sub.path : "";
      const r = await uploadWithProtection([picked], target, () => requireV1(() => v1.uploadFolder(picked, target, subdir)));
      if (!r) return; // cancelled in the encryption choice dialog
      toast.success(t("drive.shell.uploadingItemsTo", { count: r.queued, folderTitle: folderTitle(target) }));
      queued();
    } catch (err) {
      toast.error(t("drive.shell.folderUploadFailed", { errText: errText(err) }));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loc, savedId, queued, folders, sub.path]);

  // v1.0.15 (LIBRARY, item 12b): desktop drag-and-drop upload onto a folder
  // tile. OS drags fire HTML5 drag events on the tile under the cursor, so
  // the tile sets the drop target; the window-level Tauri drop event then
  // routes the dropped paths to that folder instead of the open one.
  const dropFolderRef = useRef<string | null>(null);
  const [dropFolder, setDropFolder] = useState<string | null>(null);
  const setTileDrop = useCallback((id: string | null) => {
    dropFolderRef.current = id;
    setDropFolder(id);
  }, []);
  const osDragOver = useOsFileDrop(isDesktop && !preview && !dialog, (paths) => {
    const target = dropFolderRef.current;
    setTileDrop(null);
    void doUpload(paths, target ?? undefined);
  });

  const download = useCallback(
    async (items: DriveItem[]) => {
      if (!items.length) return;
      try {
        const failed = await downloadItems(items.map((i) => i.id), prefs.downloadCollision);
        const ok = items.length - failed.length;
        if (ok > 0) toast.success(ok === 1 ? t("drive.shell.downloading", { name: items[0].name }) : t("drive.shell.downloadingFiles", { count: ok }), isAndroid ? { description: t("drive.shell.savedToDownloadNexaTg") } : isIOS ? { description: t("drive.shell.savedToFilesOnMy") } : undefined);
        if (failed.length) toast.error(t("drive.shell.couldNotStart", { count: failed.length }));
        queued();
      } catch (err) {
        toast.error(t("drive.shell.downloadFailed", { errText: errText(err) }));
      }
    },
    [queued, prefs.downloadCollision],
  );

  /** "Download folder": every file of the folder, not only the filtered rows on screen. */
  const downloadFolder = useCallback(async () => {
    const folderId = loc.kind === "folder" ? loc.id : savedId;
    const ids = (await folderFileIds(folderId)) ?? data.items.map((i) => i.id);
    if (!ids.length) {
      toast.message(t("drive.shell.thisFolderHasNoFiles"));
      return;
    }
    try {
      const failed = await downloadItems(ids, prefs.downloadCollision);
      const ok = ids.length - failed.length;
      if (ok > 0) toast.success(t("drive.shell.downloadingFrom", { count: ok, folderTitle: folderTitle(folderId) }), isAndroid ? { description: t("drive.shell.savedToDownloadNexaTg") } : isIOS ? { description: t("drive.shell.savedToFilesOnMy") } : undefined);
      if (failed.length) toast.error(t("drive.shell.couldNotStart", { count: failed.length }));
      queued();
    } catch (err) {
      toast.error(t("drive.shell.downloadFailed", { errText: errText(err) }));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loc, savedId, data.items, queued, folders, prefs.downloadCollision]);

  const openItem = useCallback((it: DriveItem) => {
    void recordOpen(it.id);
    setPreviewOverride(null);
    // A sealed (secret-folder / locked) file always goes through the
    // preview, which asks for the password — never straight into the
    // music player or archive viewer, which have no password prompt.
    if (isProtectedName(it.name)) {
      checkFolderLock(it.folder_id, true);
      setPreview(it);
    } else if (it.kind === "archive") setArchive(it);
    else if (it.kind === "audio") playQueue(visibleRef.current, it); // v1.0.14 music player
    else setPreview(it);
  }, []);

  const favorite = useCallback(
    async (items: DriveItem[]) => {
      const allFav = items.every((i) => i.favorite);
      const target = allFav ? items : items.filter((i) => !i.favorite);
      try {
        await toggleFavorites(target.map((i) => i.id));
        const ids = new Set(target.map((i) => i.id));
        data.patchItems((list) => {
          const next = list.map((f) => (ids.has(f.id) ? { ...f, favorite: !allFav } : f));
          return loc.kind === "smart" && loc.view === "favorites" ? next.filter((f) => f.favorite) : next;
        });
        toast.success(allFav ? t("drive.shell.removedFromFavorites") : t("drive.shell.addedToFavorites"));
      } catch (err) {
        toast.error(errText(err));
      }
    },
    [data, loc],
  );

  const pin = useCallback(
    async (items: DriveItem[]) => {
      const allPinned = items.every(isPinned);
      const target = allPinned ? items : items.filter((i) => !isPinned(i));
      try {
        const local: string[] = [];
        for (const it of target) if ((await togglePinBackend(it.id)) === "local") local.push(it.id);
        if (local.length) {
          setPrefs((p) => ({ pinned: allPinned ? p.pinned.filter((id) => !local.includes(id)) : [...new Set([...p.pinned, ...local])] }));
        }
        const ids = new Set(target.map((i) => i.id));
        data.patchItems((list) => {
          const next = list.map((f) => (ids.has(f.id) ? { ...f, pinned: !allPinned } : f));
          return loc.kind === "smart" && loc.view === "pinned" && allPinned ? next.filter((f) => !ids.has(f.id)) : next;
        });
        toast.success(allPinned ? t("drive.shell.unpinned") : t("common.pinned"));
      } catch (err) {
        toast.error(errText(err));
      }
    },
    [isPinned, setPrefs, data, loc],
  );

  const copyLink = useCallback(async (it: DriveItem) => {
    try {
      const link = await telegramLink(it.id);
      if (!link) {
        toast.error(t("drive.shell.thisFileIsInA"));
        return;
      }
      await copyText(link);
      toast.success(t("drive.shell.telegramLinkCopied"));
    } catch {
      toast.error(t("common.couldnTCopyTheLink"));
    }
  }, []);

  const linkAvailable = useCallback((it: DriveItem) => !!folderById(it.folder_id)?.is_public, [folderById]);

  const actions: FileMenuActions = useMemo(
    () => ({
      open: openItem,
      download: (items) => {
        // v2.0.1 (item 13): a per-file-locked file with no key in memory
        // must go through the preview unlock first — queuing the download
        // directly would fail at 0 B. The preview asks for the password,
        // then download works from there.
        if (items.length === 1) {
          const fl = getFileLock(items[0].id);
          if (fl && !fl.unlocked) return openItem(items[0]);
          // Secret-folder file: same rule — password first (preview
          // prompt), then download works from there.
          if (isProtectedName(items[0].name) && getFolderLock(items[0].folder_id)?.locked) return openItem(items[0]);
        }
        void download(items);
      },
      favorite: (items) => void favorite(items),
      pin: (items) => void pin(items),
      share: (items) => setDialog({ type: "share", items }),
      copyLink: (it) => void copyLink(it),
      move: (items) => setDialog({ type: "move", items }),
      copy: (items) => setDialog({ type: "copy", items }),
      rename: (it) => setDialog({ type: "rename-file", item: it }),
      remove: (items) => setDialog({ type: "delete", items }),
      tags: (items) => setTagIds(items.map((i) => i.id)),
      // v2.5.0 (item 1): per-file lock MANAGE / REMOVE only — the context
      // menu shows it solely for an already-locked file (see ContextMenu).
      lock: (items) => setFileLockFor(items[0]),
    }),
    [openItem, download, favorite, pin, copyLink],
  );

  const menuFor = useCallback((items: DriveItem[]) => buildFileMenu(items, actions, { isPinned, linkAvailable }), [actions, isPinned, linkAvailable]);

  /** The items an action on `it` applies to: the selection when it contains `it`. */
  const targetsFor = useCallback((it: DriveItem) => (selection.ids.has(it.id) && selection.count > 1 ? selectedItems : [it]), [selection, selectedItems]);

  const handlers: CardHandlers = useMemo(
    () => ({
      onClick: (it: DriveItem, e: MouseEvent) => selection.click(it.id, e),
      onOpen: openItem,
      onContextMenu: (it: DriveItem, e: MouseEvent) => {
        if (!selection.ids.has(it.id)) selection.set([it.id]);
        const items = selection.ids.has(it.id) && selection.count > 1 ? selectedItems : [it];
        setCtx({ anchor: { x: e.clientX, y: e.clientY }, items });
      },
      onToggle: (it: DriveItem) => selection.toggle(it.id),
      onPreview: openItem,
      onDownload: (it: DriveItem) => void download(targetsFor(it)),
      onShare: (it: DriveItem) => setDialog({ type: "share", items: targetsFor(it) }),
      onDelete: (it: DriveItem) => setDialog({ type: "delete", items: targetsFor(it) }),
    }),
    [selection, selectedItems, openItem, download, targetsFor],
  );

  /* ------------------------------------------------ folder actions */
  const folderActions: FolderActions = useMemo(
    () => ({
      rename: (f) => setDialog({ type: "rename-folder", folder: f }),
      togglePublic: (f) => {
        if (!f.is_public) return setDialog({ type: "public", folder: f });
        void requireV1(() => v1.setFolderPublic(f.id, null))
          .then(() => {
            toast.success(t("drive.shell.isPrivateNow", { title: f.title }));
            void data.reloadFolders();
          })
          .catch((err: unknown) => toast.error(errText(err)));
      },
      copyInvite: (f) => {
        void requireV1(() => v1.exportFolderInvite(f.id))
          .then(async (link) => {
            await copyText(link);
            toast.success(t("drive.shell.inviteLinkCopied"));
          })
          .catch((err: unknown) => toast.error(errText(err)));
      },
      assignGroup: (f, groupId) => {
        setPrefs((p) => ({
          groups: p.groups.map((g) => {
            const without = g.folderIds.filter((id) => id !== f.id);
            return g.id === groupId ? { ...g, folderIds: [...without, f.id] } : { ...g, folderIds: without };
          }),
        }));
        const g = prefs.groups.find((x) => x.id === groupId);
        toast.success(g ? t("drive.shell.addedTo", { title: f.title, name: g.name }) : t("drive.shell.removedFromItsGroup", { title: f.title }));
      },
      remove: (f) => setDialog({ type: "delete-folder", folder: f }),
      customize: (f) => setLookFor({ kind: "folder", folder: f }),
      lock: (f) => setLockFor(f), // v1.0.14 (SECURITY)
    }),
    [data, setPrefs, prefs.groups],
  );

  const sync = useCallback(async () => {
    setSyncing(true);
    try {
      await syncAll();
      await Promise.all([data.reloadFolders(), data.reload()]);
      toast.success(t("drive.shell.syncedWithTelegram"));
    } catch (err) {
      toast.error(t("drive.shell.syncFailed", { errText: errText(err) }));
    } finally {
      setSyncing(false);
    }
  }, [data]);

  /* ------------------------------------------------ drag and drop */
  const pointer = useSensor(PointerSensor, { activationConstraint: { distance: 6 } });
  const sensors = useSensors(...(isDesktop ? [pointer] : []));
  const collision: CollisionDetection = useCallback((args) => {
    if (args.active.data.current?.type === "file") return pointerWithin(args);
    return closestCenter({ ...args, droppableContainers: args.droppableContainers.filter((c) => c.data.current?.type === "folder") });
  }, []);

  const onDragStart = (e: DragStartEvent) => {
    const d = e.active.data.current as { type?: string; id?: string; name?: string } | undefined;
    if (d?.type !== "file" || !d.id) return;
    const count = selection.ids.has(d.id) ? selection.count : 1;
    const item = visible.find((v) => v.id === d.id);
    setDragInfo({ name: d.name ?? "", count, kind: item?.kind ?? "other" });
  };
  const onDragEnd = (e: DragEndEvent) => {
    setDragInfo(null);
    const a = e.active.data.current as { type?: string; id?: string; folderId?: string } | undefined;
    const o = e.over?.data.current as { type?: string; folderId?: string } | undefined;
    if (!a || !o) return;
    if (a.type === "folder" && o.type === "folder" && a.folderId && o.folderId && a.folderId !== o.folderId) {
      const ids = allChannels.map((f) => f.id);
      const from = ids.indexOf(a.folderId);
      const to = ids.indexOf(o.folderId);
      if (from >= 0 && to >= 0) setPrefs({ folderOrder: arrayMove(ids, from, to) });
      return;
    }
    if (a.type === "file" && a.id && o.folderId) {
      const items = selection.ids.has(a.id) ? selectedItems : visible.filter((v) => v.id === a.id);
      const moving = items.filter((i) => i.folder_id !== o.folderId);
      if (!moving.length) return;
      const dest = o.folderId;
      void moveItems(
        moving.map((i) => i.id),
        dest,
      )
        .then((failed) => {
          const ok = moving.length - failed.length;
          if (ok) toast.success(t("drive.shell.movedTo", { what: ok === 1 ? moving[0].name : t("common.fileCount", { count: ok }), folderTitle: folderTitle(dest) }));
          if (failed.length) toast.error(t("drive.shell.couldNotBeMoved", { count: failed.length }));
          void data.reload();
          void data.reloadFolders();
        })
        .catch((err: unknown) => toast.error(errText(err)));
    }
  };

  /* ------------------------------------------------ shortcuts */
  useShortcuts(isDesktop && !preview, {
    upload: () => void uploadFiles(),
    newFolder: () => setDialog({ type: "create" }),
    focusSearch: () => {
      searchRef.current?.focus();
      searchRef.current?.select();
    },
    selectAll: selection.selectAll,
    clearSelection: () => {
      if (selection.count === 0) return false;
      selection.clear();
      return true;
    },
    deleteSelected: () => selectedItems.length && setDialog({ type: "delete", items: selectedItems }),
    renameSelected: () => selectedItems.length === 1 && setDialog({ type: "rename-file", item: selectedItems[0] }),
    openSelected: () => selectedItems.length === 1 && openItem(selectedItems[0]),
    previewSelected: () => selectedItems.length >= 1 && openItem(selectedItems[0]),
    settings: openSettings,
    grid: () => setViewMode("grid"),
    list: () => setViewMode("list"),
    shortcuts: props.onOpenShortcuts,
    goBack: () => goBack(),
    moveFocus: (delta) => {
      if (!visible.length) return;
      const cur = selectedItems.length ? visible.indexOf(selectedItems[selectedItems.length - 1]) : -1;
      const next = Math.max(0, Math.min(visible.length - 1, cur + delta));
      selection.set([visible[next].id]);
      document.querySelector(`[data-file-id="${CSS.escape(visible[next].id)}"]`)?.scrollIntoView({ block: "nearest" });
    },
  });

  const onSort = (k: SortKey) => {
    if (prefs.sortKey === k) setPrefs({ sortAsc: !prefs.sortAsc });
    else setPrefs({ sortKey: k, sortAsc: k === "name" });
  };

  /* ------------------------------------------------ content */
  const inFolder = loc.kind === "folder" && !data.searchingAll;
  const q = query.trim();
  let content: ReactNode;
  const emptyNow = !data.loading && !(data.error && data.items.length === 0) && visible.length === 0 && !(sub.children.length > 0 && !query.trim());
  const homeGrid = loc.kind === "home" && !q;
  const savedFolder = folders.find((f) => f.kind === "saved") ?? { id: savedId, title: t("common.savedMessages"), kind: "saved", unread: 0, file_count: 0, is_public: false, username: null };
  if (homeGrid) {
    content = (
      <AllFoldersHome
        folders={[savedFolder, ...channels]}
        foldersLoading={data.foldersLoading}
        savedId={savedId}
        groupOf={(id) => prefs.groups.find((g) => g.folderIds.includes(id))}
        desktop={isDesktop}
        header={isDesktop}
        onOpen={openFolder}
        onOpenSmart={(view) => navigate({ kind: "smart", view })}
        onTileDragOver={setTileDrop}
        dropFolderId={dropFolder}
        menuEntries={(f) => folderMenuEntries(f, folderActions, () => undefined).filter((e) => e.key !== "group")}
        onCustomize={(f) => setLookFor({ kind: "folder", folder: f })}
        onUpload={() => void uploadFiles()}
        onCreateFolder={() => setDialog({ type: "create" })}
        onCreateSecretFolder={() => setDialog({ type: "create", secret: true })}
        selectedId={lookFor?.kind === "folder" ? lookFor.folder.id : null}
        onOpenRecent={(it, list) => openWithList(it, list)}
        onRecentMenu={(it, e) => handlers.onContextMenu(it, e)}
      />
    );
  } else if (inFolder && lockedIds.has(loc.id)) {
    // v1.0.14 (SECURITY): contents stay hidden until the folder is unlocked.
    const lf = folderById(loc.id);
    content = <LockedFolderPanel folderId={loc.id} title={folderTitle(loc.id)} onOpen={() => setLockFor(lf ?? { ...savedFolder, id: loc.id })} />;
  } else if (emptyNow) {
    if (q) content = <EmptySearch term={q} onClear={() => setQuery("")} />;
    else if (data.items.length > 0 && filtersActive(filters)) content = <EmptyFiltered onReset={() => setFilters(NO_FILTERS)} />;
    else if (loc.kind === "smart") content = <EmptySmart view={loc.view} />;
    else if (loc.kind === "home") content = <EmptySearch term={q} onClear={() => setQuery("")} />;
    // v2.6.0 (item 2): mobile empty folder gets the full upload set
    // (Upload Folder + Remote upload too); desktop keeps its FolderHeader set.
    else content = <EmptyFolder onUpload={() => void uploadFiles()} onUploadFolder={!isDesktop && inFolder && !q ? () => void uploadFolder() : undefined} onRemoteUpload={!isDesktop && inFolder && !q ? () => setDialog({ type: "remote" }) : undefined} onUploadPhotos={!isDesktop && isIOS && inFolder && !q ? () => void uploadPhotos() : undefined} onCreateSubfolder={inFolder && !q ? () => setDialog({ type: "create-subfolder" }) : undefined} compact={!isDesktop} />;
  } else if (viewMode === "list" || !isDesktop) {
    content = isDesktop ? (
      <FileList
        items={visible}
        isSelected={selection.isSelected}
        pinned={pinnedSet}
        handlers={handlers}
        loading={data.loading}
        error={data.error}
        refreshing={data.refreshing}
        onRetry={() => void data.reload()}
        sortKey={prefs.sortKey}
        sortAsc={prefs.sortAsc}
        onSort={onSort}
        onBackgroundClick={selection.clear}
        subfolders={inFolder && !q ? sub.children : []}
        onOpenSubfolder={(s) => openSubPath(s.path)}
        onSubfolderMenu={(s, a) => setSubCtx({ anchor: a, sub: s })}
        onMarqueeSelect={onMarqueeSelect}
      />
    ) : null;
  } else {
    content = (
      <FileGrid
        items={visible}
        scale={prefs.cardScale}
        isSelected={selection.isSelected}
        pinned={pinnedSet}
        handlers={handlers}
        loading={data.loading}
        error={data.error}
        refreshing={data.refreshing}
        onRetry={() => void data.reload()}
        onBackgroundClick={selection.clear}
        subfolders={inFolder && !q ? sub.children : []}
        onOpenSubfolder={(s) => openSubPath(s.path)}
        onSubfolderMenu={(s, a) => setSubCtx({ anchor: a, sub: s })}
        onMarqueeSelect={onMarqueeSelect}
      />
    );
  }

  const openWithList = (f: DriveItem, list: DriveItem[]) => {
    void recordOpen(f.id);
    // Sealed file (Recent / Library / Continue): preview first, so
    // the secret-folder password is asked on this device too.
    if (isProtectedName(f.name)) {
      checkFolderLock(f.folder_id, true);
      setPreviewOverride(list);
      setPreview(f);
      return;
    }
    if (f.kind === "audio") return void playQueue(list, f); // v1.0.14 music player
    setPreviewOverride(list);
    if (f.kind === "archive") setArchive(f);
    else setPreview(f);
  };
  const libraryNode = (
    <Suspense fallback={null}>
    <LibraryHub
      key={libraryTab}
      initialTab={libraryTab}
      folders={folders}
      onClose={() => setLibraryOpen(false)}
      externalVersion={libVersion}
      onDriveChanged={() => void data.reload()}
      onOpenFile={openWithList}
    />
    </Suspense>
  );

  const openLibraryLink = (l: LibraryLink) => {
    if (l === "shared") {
      relockAllUnlockedFolders();
      if (props.onOpenSettingsTab) props.onOpenSettingsTab("sharing");
      else props.onOpenSettings();
      return;
    }
    setLibraryTab(l === "trash" ? "bin" : l === "storage" ? "drive" : "search");
    setLibLink(l);
    setLibraryOpen(true);
  };

  const model: DriveModel = {
    libraryOpen,
    setLibraryOpen,
    libraryNode,
    openWithList,
    previewOpen: !!preview,
    loc,
    navigate,
    goBack,
    title,
    folders,
    channels,
    savedId,
    currentFolderId,
    visible,
    sub: subNav,
    data,
    selection,
    selectedItems,
    query,
    setQuery,
    scope,
    setScope,
    filters,
    setFilters,
    pinnedSet,
    handlers,
    menuFor,
    actions,
    folderActions,
    uploadFiles: () => void uploadFiles(),
    uploadFolder: () => void uploadFolder(),
    uploadPhotos: () => void uploadPhotos(),
    openRemote: () => setDialog({ type: "remote" }),
    openCreate: (secret) => setDialog({ type: "create", secret }),
    openSettings,
    relockFolders: relockAllUnlockedFolders,
    openLibraryLink,
    openCreateSubfolder: () => {
      if (loc.kind === "folder") setDialog({ type: "create-subfolder" });
    },
    deleteSubfolder: (s) => setDialog({ type: "delete-subfolder", sub: s }),
    customizeSubfolder: (s) => setLookFor({ kind: "sub", folderId: currentFolderId, path: s.path, name: s.name, count: s.count }),
    sync: () => void sync(),
    syncing,
    logout: () => setDialog({ type: "logout" }),
    connected: connectedShown,
    bandwidth: bandwidthV1 === null && props.transfers.length === 0 ? null : bandwidth,
    groups: prefs.groups,
    activeGroup,
    setActiveGroup,
    setGroups: (g) => setPrefs({ groups: g }),
    hideGroups: prefs.hideGroups,
    toggleHideGroups,
    content,
    props,
  };

  // v1.0.6 desktop header: "N items · size"; transfers indicator count.
  const totalBytes = useMemo(() => visible.reduce((n, f) => n + (f.size || 0), 0), [visible]);
  const transfersShown = relevantTransfers(props.transfers).filter((tt) => tt.status !== "done" && tt.status !== "skipped").length;
  const previewList = useMemo(() => visible, [visible]);
  // v3.1.0 (W2): fast section/folder transition on the desktop content
  // wrapper — visual only, no remount (scroll, marquee, drag-drop and
  // back/forward history untouched).
  const sectionRef = useSectionEnter<HTMLDivElement>(
    libraryOpen
      ? `library:${libraryTab}`
      : loc.kind === "folder"
        ? `folder:${loc.id}:${sub.path}`
        : loc.kind === "smart"
          ? `smart:${loc.view}`
          : "home",
  );

  return (
    <DndContext sensors={sensors} collisionDetection={collision} onDragStart={onDragStart} onDragEnd={onDragEnd} onDragCancel={() => setDragInfo(null)}>
      {isDesktop ? (
        <div className="nx-ambient flex h-full text-nx-text">
          <Sidebar
            loc={loc}
            onNavigate={navigate}
            connected={connectedShown}
            onNewUpload={() => void uploadFiles()}
            onLibraryLink={openLibraryLink}
            activeLibrary={libraryOpen ? libLink : null}
            libraryOpen={libraryOpen}
            onOpenSettings={openSettings}
            onFocusSearch={() => {
              searchRef.current?.focus();
              searchRef.current?.select();
            }}
          />
          <main ref={mainRef} className="flex min-w-0 flex-1 flex-col">
            <TopBar
              ref={searchRef}
              query={query}
              onQuery={setQuery}
              onSearchEnter={() => scope === "all" && void data.runGlobalSearch(query)}
              scope={scope}
              onRefresh={() => void sync()}
              syncing={syncing}
              onSync={() => void sync()}
              theme={props.theme}
              onToggleTheme={props.onToggleTheme}
              onSettings={openSettings}
              onLogout={() => setDialog({ type: "logout" })}
              onAddAccount={props.onAddAccount}
              onAccountChanged={props.onAccountChanged}
              connected={connectedShown}
              onShortcuts={props.onOpenShortcuts}
              onHelp={props.onOpenHelp}
              transfersCount={transfersShown}
              transfersOpen={props.transfersOpen}
              onToggleTransfers={props.onToggleTransfers}
              onBack={() => void goBack()}
              onForward={goForward}
              canBack={libraryOpen || navStacks.back.length > 0}
              canForward={navStacks.fwd.length > 0}
            />
            {props.banner}
            <div ref={sectionRef} className="flex min-h-0 flex-1 flex-col">
            {libraryOpen ? (
              libraryNode
            ) : homeGrid ? (
              content
            ) : (
            <>
            <FolderHeader
              title={title}
              eyebrow={loc.kind !== "smart" ? t("drive.shell.driveFolders") : t("drive.shell.driveLibrary")}
              count={visible.length}
              totalBytes={totalBytes}
              onUploadFiles={() => void uploadFiles()}
              onUploadFolder={() => void uploadFolder()}
              onRemoteUpload={() => setDialog({ type: "remote" })}
              onCreateSubfolder={inFolder && !q ? () => setDialog({ type: "create-subfolder" }) : undefined}
              onCreateFolder={() => setDialog({ type: "create" })}
              onCreateSecretFolder={() => setDialog({ type: "create", secret: true })}
              onDownloadFolder={inFolder && data.items.length ? () => void downloadFolder() : null}
              query={query}
              scope={scope}
              filters={filters}
              onFilters={setFilters}
              onScope={setScope}
              sortKey={prefs.sortKey}
              sortAsc={prefs.sortAsc}
              onSort={onSort}
              viewMode={viewMode}
              cardScale={prefs.cardScale}
              onCardScale={(n) => setPrefs({ cardScale: n })}
              selectionBar={
                selection.count > 0 ? (
                  <SelectionBar
                    count={selection.count}
                    onDownload={() => void download(selectedItems)}
                    onMove={() => setDialog({ type: "move", items: selectedItems })}
                    onCopy={() => setDialog({ type: "copy", items: selectedItems })}
                    onShare={() => setDialog({ type: "share", items: selectedItems })}
                    onFavorite={() => void favorite(selectedItems)}
                    onCreateSubfolder={inFolder ? () => setDialog({ type: "create-subfolder" }) : undefined}
                    onClear={selection.clear}
                    onDelete={() => setDialog({ type: "delete", items: selectedItems })}
                  />
                ) : null
              }
            />
            {inFolder && !query.trim() && <SubfolderBar sub={subNav} rootTitle={title} />}
            {inFolder && !q && selection.count === 0 && visible.length > 0 && viewMode === "grid" && sub.children.length === 0 && <div className="nx-lbl shrink-0 px-[22px] pb-0 pt-0.5">{t("drive.shell.files")}</div>}
            <div className="flex min-h-0 flex-1 flex-col">{content}</div>
            </>
            )}
            </div>
          </main>
        </div>
      ) : (
        <MobileShell m={model} />
      )}

      <DragOverlay dropAnimation={null}>
        {dragInfo && (
          <div className="nx-glass-strong pointer-events-none inline-flex max-w-64 items-center gap-2 rounded-[12px] px-2.5 py-1.5 text-ui shadow-floating">
            <FileTypeIcon kind={dragInfo.kind} name={dragInfo.name} size={16} />
            <span className="truncate">{dragInfo.name}</span>
            {dragInfo.count > 1 && <span className="nx-grad rounded-full px-1.5 text-badge font-semibold">{dragInfo.count}</span>}
          </div>
        )}
      </DragOverlay>

      {osDragOver && <DropOverlay folderName={folderTitle(currentFolderId)} />}

      {isDesktop && (
        <Menu open={!!ctx} onClose={() => setCtx(null)} anchor={ctx?.anchor ?? null} header={ctx ? (ctx.items.length === 1 ? ctx.items[0].name : t("common.filesSelected", { count: ctx.items.length })) : undefined} entries={ctx ? menuFor(ctx.items) : []} />
      )}

      {/* v1.0.15: sub-folder menu (right-click a sub-folder tile/row): Customize, Delete. */}
      {isDesktop && (
        <Menu
          open={!!subCtx}
          onClose={() => setSubCtx(null)}
          anchor={subCtx?.anchor ?? null}
          header={subCtx?.sub.name}
          entries={
            subCtx
              ? [
                  {
                    key: "customize",
                    label: t("drive.look.customize"),
                    icon: <Palette />,
                    onSelect: () => {
                      setLookFor({ kind: "sub", folderId: currentFolderId, path: subCtx.sub.path, name: subCtx.sub.name, count: subCtx.sub.count });
                      setSubCtx(null);
                    },
                  },
                  { key: "d", divider: true },
                  {
                    key: "delete",
                    label: t("drive.subfolders.deleteSubfolder"),
                    icon: <Trash2 />,
                    danger: true,
                    onSelect: () => {
                      setDialog({ type: "delete-subfolder", sub: subCtx.sub });
                      setSubCtx(null);
                    },
                  },
                ]
              : []
          }
        />
      )}

      <Suspense fallback={null}>
      {preview && (
      <PreviewModal
        file={preview}
        files={previewOverride ?? previewList}
        onNavigate={(f) => {
          const it = (previewOverride ?? visible).find((v) => v.id === f.id);
          if (it) {
            void recordOpen(it.id);
            setPreview(it);
          }
        }}
        onClose={() => setPreview(null)}
        onDownload={(f) => {
          const it = (previewOverride ?? visible).find((v) => v.id === f.id) ?? preview;
          if (it) void download([it]);
        }}
      />
      )}

      {archive && (
      <ArchiveViewer
        file={archive}
        files={previewOverride ?? previewList}
        onNavigate={(f) => setArchive(f)}
        onClose={() => setArchive(null)}
        folders={[...folders.filter((f) => f.kind === "saved"), ...allChannels]}
        onUploadsQueued={queued}
      />
      )}
      {tagIds && <CollectionsTagsDialog fileIds={tagIds} onClose={() => setTagIds(null)} onChanged={() => setLibVersion((v) => v + 1)} />}
      </Suspense>

      <CreateFolderDialog
        open={dialog?.type === "create"}
        secret
        initialSecret={dialog?.type === "create" && !!dialog.secret}
        onClose={() => setDialog(null)}
        onCreate={async (tt, secretPassword) => {
          const reuse = secretPassword && createdSecretRef.current?.title === tt ? createdSecretRef.current : null;
          const f = reuse ? { id: reuse.id } : await v0.createFolder(tt);
          if (secretPassword) {
            if (!f?.id) throw new Error(t("dialogs.createFolder.secretLockFailed", { error: "" }));
            createdSecretRef.current = { title: tt, id: f.id };
            try {
              const r = await securityApi.lockFolder(f.id, secretPassword, secretPassword);
              setFolderLock(f.id, r.info);
              createdSecretRef.current = null;
              toast.success(t("drive.shell.folderCreated", { name: tt }));
              await data.reloadFolders().catch(() => undefined);
              // The password was just set: this first entry is allowed;
              // leaving the folder locks it like any other entry.
              secretEntryRef.current = f.id;
              navigate({ kind: "folder", id: f.id });
              return r.recoveryCode;
            } catch (err) {
              await data.reloadFolders().catch(() => undefined);
              throw new Error(t("dialogs.createFolder.secretLockFailed", { error: errText(err) }));
            }
          }
          createdSecretRef.current = null;
          toast.success(t("drive.shell.folderCreated", { name: tt }));
          await data.reloadFolders();
          if (f?.id) navigate({ kind: "folder", id: f.id });
        }}
      />
      {/* v1.0.15: create a sub-folder inside any folder. */}
      <CreateFolderDialog
        open={dialog?.type === "create-subfolder"}
        onClose={() => setDialog(null)}
        title={t("drive.subfolders.createSubfolder")}
        confirmLabel={t("drive.subfolders.create")}
        note={t("drive.subfolders.createNote")}
        placeholder={t("drive.subfolders.namePlaceholder")}
        onCreate={async (name) => {
          const r = sub.create(name);
          if (!r.ok) throw new Error(r.reason === "exists" ? t("drive.subfolders.alreadyExists") : t("drive.subfolders.invalidName"));
          toast.success(t("drive.subfolders.created", { name: r.path.split("/").pop() ?? name }));
          openSubPath(r.path);
        }}
      />
      {/* v1.0.15: delete a sub-folder — its files go to the Recycle Bin first. */}
      <ConfirmDialog
        open={dialog?.type === "delete-subfolder"}
        title={t("drive.subfolders.deleteTitle")}
        body={
          dialog?.type === "delete-subfolder" ? (
            <>
              <span className="font-medium text-nx-text">“{dialog.sub.name}”</span> —{" "}
              {t("drive.subfolders.deleteBody", { count: dialog.sub.count })}
            </>
          ) : null
        }
        confirmLabel={t("common.delete")}
        busyLabel={t("drive.shell.deleting")}
        onClose={() => setDialog(null)}
        onConfirm={async () => {
          if (dialog?.type !== "delete-subfolder") return;
          const s = dialog.sub;
          const ids = sub.fileIdsIn(s.path);
          if (ids.length) {
            const failed = await binDelete(ids)
              .then((r) => r.failed)
              .catch((err: unknown) => {
                if (isMissingCommand(err)) return deleteItems(ids);
                throw err;
              });
            if (failed.length === ids.length) throw new Error(t("drive.shell.theFilesCouldNotBe2"));
          }
          sub.remove(s.path);
          if (sub.path === s.path || sub.path.startsWith(s.path + "/")) {
            subPathRef.current = parentOf(s.path);
            sub.setPath(parentOf(s.path));
          }
          // History must never land inside the deleted sub-folder.
          applyNavStacks(
            navPrune(
              navStacksRef.current,
              (e) => !(e.loc.kind === "folder" && e.loc.id === currentFolderId && (e.sub === s.path || e.sub.startsWith(s.path + "/"))),
            ),
          );
          toast.success(t("drive.subfolders.deleted", { name: s.name }));
          void data.reload();
          void data.reloadFolders();
        }}
      />
      <RenameDialog
        open={dialog?.type === "rename-file" || dialog?.type === "rename-folder"}
        kind={dialog?.type === "rename-folder" ? "folder" : "file"}
        initial={dialog?.type === "rename-file" ? dialog.item.name : dialog?.type === "rename-folder" ? dialog.folder.title : ""}
        onClose={() => setDialog(null)}
        onRename={async (name) => {
          if (dialog?.type === "rename-file") {
            const id = dialog.item.id;
            await v0.renameFile(id, name);
            data.patchItems((list) => list.map((f) => (f.id === id ? { ...f, name } : f)));
            toast.success(t("drive.shell.renamed"));
          } else if (dialog?.type === "rename-folder") {
            await requireV1(() => v1.renameFolder(dialog.folder.id, name));
            await data.reloadFolders();
            toast.success(t("drive.shell.folderRenamed"));
          }
        }}
      />
      <MoveDialog
        open={dialog?.type === "move" || dialog?.type === "copy"}
        mode={dialog?.type === "copy" ? "copy" : "move"}
        title={
          dialog?.type === "move"
            ? dialog.items.length === 1
              ? t("drive.shell.moveToFolder", { name: dialog.items[0].name })
              : t("drive.shell.moveFilesToFolder", { count: dialog.items.length })
            : dialog?.type === "copy"
              ? dialog.items.length === 1
                ? t("drive.shell.copyToFolder", { name: dialog.items[0].name })
                : t("drive.shell.copyFilesToFolder", { count: dialog.items.length })
              : ""
        }
        folders={[...folders.filter((f) => f.kind === "saved"), ...allChannels]}
        excludeId={dialog?.type === "move" && dialog.items.every((i) => i.folder_id === dialog.items[0].folder_id) ? dialog.items[0].folder_id : null}
        onClose={() => setDialog(null)}
        onCreateFolder={() => setDialog({ type: "create" })}
        onMove={async (dest) => {
          if (dialog?.type !== "move" && dialog?.type !== "copy") return;
          const items = dialog.items;
          const isCopy = dialog.type === "copy";
          const failed = isCopy ? await copyItems(items.map((i) => i.id), dest) : await moveItems(items.map((i) => i.id), dest);
          if (failed.length === items.length) throw new Error(isCopy ? t("drive.shell.theFilesCouldNotBeCopied") : t("drive.shell.theFilesCouldNotBe"));
          const ok = items.length - failed.length;
          toast.success(
            isCopy
              ? t("drive.shell.copiedTo", { what: ok === 1 ? items[0].name : t("common.fileCount", { count: ok }), folderTitle: folderTitle(dest) })
              : t("drive.shell.movedTo", { what: ok === 1 ? items[0].name : t("common.fileCount", { count: ok }), folderTitle: folderTitle(dest) }),
          );
          if (failed.length) toast.error(isCopy ? t("drive.shell.couldNotBeCopied", { count: failed.length }) : t("drive.shell.couldNotBeMoved", { count: failed.length }));
          selection.clear();
          void data.reload();
          void data.reloadFolders();
        }}
      />
      <ConfirmDialog
        open={dialog?.type === "delete"}
        title={dialog?.type === "delete" && dialog.items.length > 1 ? t("drive.shell.deleteFiles", { count: dialog.items.length }) : t("drive.shell.deleteFile")}
        body={
          dialog?.type === "delete" ? (
            <>
              {dialog.items.length === 1 ? (
                <>
                  <span className="font-medium text-nx-text">“{dialog.items[0].name}”</span>{" "}{t("drive.bin.willMoveOne")}</>
              ) : (
                <>{t("drive.bin.willMoveMany", { count: dialog.items.length })}</>
              )}{" "}{t("drive.bin.restoreWithin", { count: 30 })}</>
          ) : null
        }
        confirmLabel={t("common.delete")}
        busyLabel={t("drive.shell.deleting")}
        onClose={() => setDialog(null)}
        onConfirm={async () => {
          if (dialog?.type !== "delete") return;
          const items = dialog.items;
          // v1.0.14: to the Recycle Bin (older backend: delete as before).
          const ids = items.map((i) => i.id);
          const failed = await binDelete(ids).then((r) => r.failed).catch((err: unknown) => {
            if (isMissingCommand(err)) return deleteItems(ids);
            throw err;
          });
          if (failed.length === items.length) throw new Error(t("drive.shell.theFilesCouldNotBe2"));
          const gone = new Set(items.map((i) => i.id).filter((id) => !failed.includes(id)));
          data.patchItems((list) => list.filter((f) => !gone.has(f.id)));
          selection.clear();
          toast.success(t("drive.bin.movedToBin", { count: gone.size }));
          if (failed.length) toast.error(t("drive.shell.couldNotBeDeleted", { count: failed.length }));
          void data.reloadFolders();
        }}
      />
      <ConfirmDialog
        open={dialog?.type === "delete-folder"}
        title={t("drive.shell.deleteFolder")}
        body={
          dialog?.type === "delete-folder" ? (
            <>
              <span className="font-medium text-nx-text">“{dialog.folder.title}”</span>{" "}{t("drive.bin.folderWillBeDeleted", { count: 30 })}</>
          ) : null
        }
        confirmLabel={t("drive.shell.deleteFolder2")}
        busyLabel={t("drive.shell.deleting")}
        onClose={() => setDialog(null)}
        onConfirm={async () => {
          if (dialog?.type !== "delete-folder") return;
          const f = dialog.folder;
          // v1.0.14: the folder's files go to the Recycle Bin first.
          await binDeleteFolder(f.id).catch((err: unknown) => {
            if (isMissingCommand(err)) return requireV1(() => v1.deleteFolder(f.id));
            throw err;
          });
          toast.success(t("drive.shell.folderDeleted", { title: f.title }));
          if (loc.kind === "folder" && loc.id === f.id) navigate({ kind: "home" });
          applyNavStacks(navPrune(navStacksRef.current, (e) => !(e.loc.kind === "folder" && e.loc.id === f.id)));
          setPrefs((p) => ({ folderOrder: p.folderOrder.filter((id) => id !== f.id), groups: p.groups.map((g) => ({ ...g, folderIds: g.folderIds.filter((id) => id !== f.id) })) }));
          await data.reloadFolders();
        }}
      />
      <FolderCustomizeDialog
        open={!!lookFor}
        folderId={lookFor ? (lookFor.kind === "sub" ? `sub:${lookFor.folderId}/${lookFor.path}` : lookFor.folder.id) : ""}
        title={
          lookFor
            ? lookFor.kind === "sub"
              ? lookFor.name
              : lookFor.folder.kind === "saved"
                ? t("common.savedMessages")
                : lookFor.folder.title
            : ""
        }
        saved={lookFor?.kind === "folder" && lookFor.folder.kind === "saved"}
        initial={lookFor ? (lookFor.kind === "sub" ? sub.lookFor(lookFor.path) : folderLooks.get(lookFor.folder.id) ?? null) : null}
        onClose={() => setLookFor(null)}
        desktop={isDesktop}
        count={lookFor?.kind === "folder" ? lookFor.folder.file_count : lookFor?.count}
        onRename={
          lookFor?.kind === "folder" && lookFor.folder.kind !== "saved"
            ? () => {
                const f = lookFor.folder;
                setLookFor(null);
                setDialog({ type: "rename-folder", folder: f });
              }
            : undefined
        }
        onSave={
          lookFor?.kind === "sub"
            ? (look) => {
                sub.saveLook(lookFor.path, look);
              }
            : undefined
        }
      />
      {/* v1.0.14 (SECURITY): secret folder — lock a plain folder, or
          unlock / manage an existing lock. Closing the dialog while
          outside the folder locks it again, so entering it afterwards
          asks the password like every other entry. */}
      <FolderLockDialog
        open={!!lockFor}
        folderId={lockFor?.id ?? ""}
        title={lockFor ? folderTitle(lockFor.id) : ""}
        onClose={() => {
          if (lockFor && !(loc.kind === "folder" && loc.id === lockFor.id)) relockFolderNow(lockFor.id);
          setLockFor(null);
        }}
      />
      {/* v2.5.0 (item 1): manage / remove an EXISTING single file's password only — no new file lock can be started from the UI */}
      <FileLockDialog
        fileId={fileLockFor?.id ?? ""}
        title={fileLockFor ? displayName(fileLockFor, cryptoState) : ""}
        open={!!fileLockFor}
        onClose={() => setFileLockFor(null)}
      />
      <MiniPlayer desktop={isDesktop} />
      <ConfirmDialog
        open={dialog?.type === "logout"}
        title={t("drive.shell.logOut")}
        icon={<LogOut />}
        body={t("drive.shell.youWillBeSignedOut")}
        confirmLabel={t("common.logOut")}
        busyLabel={t("drive.shell.loggingOut")}
        onClose={() => setDialog(null)}
        onConfirm={async () => {
          await props.onSignOut();
        }}
      />
      <Latch when={dialog?.type === "remote"}>
        <RemoteUploadDialog
          open={dialog?.type === "remote"}
          folders={[...folders.filter((f) => f.kind === "saved"), ...allChannels]}
          defaultFolderId={currentFolderId}
          onClose={() => setDialog(null)}
          onStart={async (url, folderId) => {
            // Honour the encryption upload mode (ask / standard / encrypted).
            const mode = await chooseUploadMode(1);
            if (mode === null) return;
            await requireV1(() => v1.uploadFromUrl(url, folderId, mode === "encrypted"));
            toast.success(t("drive.shell.remoteUploadStartedTo", { folderTitle: folderTitle(folderId) }));
            queued();
          }}
        />
      </Latch>
      <Latch when={dialog?.type === "share"}>
        <ShareDialog open={dialog?.type === "share"} items={dialog?.type === "share" ? dialog.items : []} onClose={() => setDialog(null)} />
      </Latch>
      <Latch when={dialog?.type === "public"}>
        <MakePublicDialog
          open={dialog?.type === "public"}
          folderTitle={dialog?.type === "public" ? dialog.folder.title : ""}
          onClose={() => setDialog(null)}
          onConfirm={async (username) => {
            if (dialog?.type !== "public") return;
            await requireV1(() => v1.setFolderPublic(dialog.folder.id, username));
            toast.success(t("drive.shell.isPublicNow", { title: dialog.folder.title }));
            await data.reloadFolders();
          }}
        />
      </Latch>
    </DndContext>
  );
}
