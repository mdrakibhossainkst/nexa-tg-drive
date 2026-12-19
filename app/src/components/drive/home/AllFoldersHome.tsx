/**
 * All-folders home (v3.1.1 demo layout): a "Folders" section of slim
 * folder cards — coloured icon tile top-left, name below it, item count
 * under the name; 2 columns on phones, the same cards wider on desktop —
 * then a "Recent files" section of slim rows with a "See all" link into
 * the Recent view. Smart folders (Photos / Videos / Documents /
 * Favorites) sit in the same card grid, in the same language.
 * `FolderTile` is exported so other features (e.g. a lock badge) can
 * decorate the same tile.
 */
import { useEffect, useState, type MouseEvent, type ReactNode } from "react";
import {
  Ellipsis,
  EllipsisVertical,
  File as FileIcon,
  FileImage,
  FileMusic,
  FileText,
  FileVideo,
  FolderPlus,
  Plus,
  Globe,
  Lock,
  Palette,
  Star,
  Upload,
} from "lucide-react";
import { Button, cx, IconButton, Menu, Skeleton, type MenuEntry } from "../../../ui/primitives";
import { ActionSheet } from "../ContextMenu";
import { useLongPress } from "../hooks";
import { fetchSmartView, type DriveFolder, type DriveItem } from "../driveApi";
import type { SmartView } from "../../../lib/api-v1";
import { useFolderLooks, type FolderLook } from "../../../lib/folderLook";
import { FolderIconTile } from "../../../lib/folderArt";
import { formatBytes } from "../../../lib/format";
import { t } from "../../../lib/i18n";
import { useViewMode } from "../../../lib/viewMode";
import { ViewModeToggle } from "../ViewModeToggle";
import { FolderLockBadge } from "../../security/SecurityUI";
import { useSecurity } from "../../../lib/api-security";
import { ProtectionBadge } from "../../crypto/ProtectionBadge";
import { displayName, useCrypto } from "../../../lib/api-crypto";

export function FolderTile({
  folder,
  saved,
  look,
  groupColor,
  onOpen,
  onMenu,
  badge,
  phone,
  selected,
  dropActive,
  onTileDragOver,
  onTileDragLeave,
}: {
  folder: DriveFolder;
  saved: boolean;
  look?: FolderLook;
  groupColor?: string;
  onOpen: () => void;
  onMenu: (anchor: { x: number; y: number }) => void;
  /** Extra marker in the top corner (e.g. a lock badge). */
  badge?: ReactNode;
  /** Phone layout (same slim card, 2-column grid). */
  phone?: boolean;
  /** Highlight (e.g. while its Customize panel is open). */
  selected?: boolean;
  /** OS file drag hovering this tile — highlight it as a drop target. */
  dropActive?: boolean;
  onTileDragOver?: (folderId: string) => void;
  onTileDragLeave?: () => void;
}) {
  const title = saved ? t("common.savedMessages") : folder.title;
  const long = useLongPress(() => {
    const r = document.querySelector<HTMLElement>(`[data-folder-tile="${CSS.escape(folder.id)}"]`)?.getBoundingClientRect();
    onMenu({ x: r ? r.left + 12 : 40, y: r ? r.bottom - 8 : 120 });
  });
  return (
    <div
      data-folder-tile={folder.id}
      className="group/tile relative"
      onContextMenu={(e) => {
        e.preventDefault();
        onMenu({ x: e.clientX, y: e.clientY });
      }}
      // OS file drags fire these events on the tile; the actual drop
      // arrives via the window Tauri event, which the drive shell routes
      // to this folder. onDrop only stops the browser from navigating —
      // it must not upload (that would double-queue).
      onDragOver={(e) => {
        if (!onTileDragOver) return;
        e.preventDefault();
        onTileDragOver(folder.id);
      }}
      onDragLeave={() => onTileDragLeave?.()}
      onDrop={(e) => {
        e.preventDefault();
        onTileDragLeave?.();
      }}
    >
      <button
        type="button"
        {...long.handlers}
        onClick={() => {
          if (long.firedRef.current) return;
          onOpen();
        }}
        aria-label={title}
        data-selected={selected ? "true" : undefined}
        className={cx("nx-ftile", phone && "nx-ftile--phone", dropActive && "nx-ftile--drop")}
      >
        <FolderIconTile look={look} saved={saved} size={40} />
        <span className="mt-2.5 flex w-full min-w-0 flex-col">
          {/* Phone: long names wrap to 2 lines (never "Nexa Camera Ba…")
              and the 2-line height is always reserved, so every card in
              a row is the same height and nothing shifts while scrolling. */}
          <span className={cx("max-w-full text-[14.5px] font-semibold leading-5 text-nx-text", phone ? "line-clamp-2 min-h-10 break-words" : "truncate")} title={title}>{title}</span>
          <span className="nx-tabular mt-0.5 flex max-w-full items-center gap-1.5 text-[12px] leading-4 text-nx-text3">
            <span className="truncate">{t("drive.home.itemCount", { count: folder.file_count })}</span>
            {/* Inline too: the corner badge sits under the desktop ⋯
                button, so the lock must also read beside the count. */}
            <FolderLockBadge folderId={folder.id} />
            {folder.is_public && <Globe size={11} aria-label={t("drive.sidebar.public")} />}
            {groupColor && <span className="size-1.5 shrink-0 rounded-full" style={{ background: groupColor }} />}
          </span>
        </span>
      </button>
      {badge && <span className="pointer-events-none absolute end-2 top-2">{badge}</span>}
      {!phone && (
        <span className="absolute end-1.5 top-1.5" onPointerDown={(e) => e.stopPropagation()}>
          <IconButton
            label={t("drive.sidebar.folderActionsFor", { title })}
            size={32}
            onClick={(e) => {
              const r = e.currentTarget.getBoundingClientRect();
              onMenu({ x: r.left, y: r.bottom + 4 });
            }}
          >
            <Ellipsis size={17} />
          </IconButton>
        </span>
      )}
    </div>
  );
}

/** Section heading in the demo language: title left, blue link right. */
function SectionHead({ title, linkLabel, onLink, right }: { title: string; linkLabel?: string; onLink?: () => void; right?: ReactNode }) {
  return (
    <div className="mb-3 mt-6 flex items-center gap-2 first:mt-1">
      <h2 className="nx-display min-w-0 flex-1 truncate text-[17px] font-semibold leading-6">{title}</h2>
      {linkLabel && onLink && (
        <button type="button" onClick={onLink} className="shrink-0 text-[13px] font-medium text-nx-accent">
          {linkLabel}
        </button>
      )}
      {right}
    </div>
  );
}

/** v3.2.0 List view: one full-width folder row — icon left, name + count,
    actions right. Same open / menu / long-press / OS-drop behaviour as
    FolderTile, so nothing is lost by switching views. */
export function FolderRow({
  folder,
  saved,
  look,
  groupColor,
  onOpen,
  onMenu,
  phone,
  selected,
  dropActive,
  onTileDragOver,
  onTileDragLeave,
}: {
  folder: DriveFolder;
  saved: boolean;
  look?: FolderLook;
  groupColor?: string;
  onOpen: () => void;
  onMenu: (anchor: { x: number; y: number }) => void;
  phone?: boolean;
  selected?: boolean;
  dropActive?: boolean;
  onTileDragOver?: (folderId: string) => void;
  onTileDragLeave?: () => void;
}) {
  const title = saved ? t("common.savedMessages") : folder.title;
  const long = useLongPress(() => {
    const r = document.querySelector<HTMLElement>(`[data-folder-tile="${CSS.escape(folder.id)}"]`)?.getBoundingClientRect();
    onMenu({ x: r ? r.left + 12 : 40, y: r ? r.bottom - 8 : 120 });
  });
  return (
    <div
      data-folder-tile={folder.id}
      className="relative"
      onContextMenu={(e) => {
        e.preventDefault();
        onMenu({ x: e.clientX, y: e.clientY });
      }}
      onDragOver={(e) => {
        if (!onTileDragOver) return;
        e.preventDefault();
        onTileDragOver(folder.id);
      }}
      onDragLeave={() => onTileDragLeave?.()}
      onDrop={(e) => {
        e.preventDefault();
        onTileDragLeave?.();
      }}
    >
      <button
        type="button"
        {...long.handlers}
        onClick={() => {
          if (long.firedRef.current) return;
          onOpen();
        }}
        aria-label={title}
        data-selected={selected ? "true" : undefined}
        className={cx(
          "flex w-full select-none items-center gap-3.5 rounded-[18px] border bg-nx-glass p-3.5 text-start transition-colors hover:bg-nx-hover active:scale-[0.995]",
          dropActive || selected ? "border-[color-mix(in_srgb,var(--nx-accent)_45%,transparent)] bg-nx-selected" : "border-nx-border-subtle",
        )}
      >
        <FolderIconTile look={look} saved={saved} size={44} />
        <span className="min-w-0 flex-1">
          <span className={cx("block text-[14.5px] font-semibold leading-5 text-nx-text", phone ? "line-clamp-2 break-words" : "truncate")} title={title}>{title}</span>
          <span className="nx-tabular mt-0.5 flex items-center gap-1.5 text-[12px] leading-4 text-nx-text3">
            <span className="truncate">{t("drive.home.itemCount", { count: folder.file_count })}</span>
            {folder.is_public && <Globe size={11} aria-label={t("drive.sidebar.public")} />}
            <FolderLockBadge folderId={folder.id} />
            {groupColor && <span className="size-1.5 shrink-0 rounded-full" style={{ background: groupColor }} />}
          </span>
        </span>
      </button>
      {!phone && (
        <span className="absolute end-2 top-1/2 -translate-y-1/2" onPointerDown={(e) => e.stopPropagation()}>
          <IconButton
            label={t("drive.sidebar.folderActionsFor", { title })}
            size={32}
            onClick={(e) => {
              const r = e.currentTarget.getBoundingClientRect();
              onMenu({ x: r.left, y: r.bottom + 4 });
            }}
          >
            <Ellipsis size={17} />
          </IconButton>
        </span>
      )}
    </div>
  );
}

const RECENT_TILE: Record<string, { bg: string; Icon: typeof FileIcon }> = {
  image: { bg: "#2F6BFF", Icon: FileImage },
  video: { bg: "#7C3AED", Icon: FileVideo },
  audio: { bg: "#DB2777", Icon: FileMusic },
  pdf: { bg: "#EA580C", Icon: FileText },
  document: { bg: "#0891B2", Icon: FileText },
};

function recentWhen(unixSecs: number): string {
  if (!unixSecs) return "";
  const d = new Date(unixSecs * 1000);
  const now = new Date();
  const day = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((day(now) - day(d)) / 86_400_000);
  if (diff === 0) return t("drive.home.today");
  if (diff === 1) return t("drive.home.yesterday");
  return d.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" });
}

export function AllFoldersHome({
  folders,
  foldersLoading,
  savedId,
  groupOf,
  desktop,
  onOpen,
  onOpenSmart,
  onTileDragOver,
  dropFolderId,
  menuEntries,
  onCustomize,
  onUpload,
  onCreateFolder,
  onCreateSecretFolder,
  header,
  selectedId,
  onOpenRecent,
  onRecentMenu,
}: {
  /** Saved Messages + channel folders (group filter applied by the caller). */
  folders: DriveFolder[];
  /** First folder-list load running: skeleton cards hold the grid's
   *  shape so folders do not pop in and shift everything (2026-12-17). */
  foldersLoading?: boolean;
  savedId: string;
  groupOf: (id: string) => { color: string } | undefined;
  desktop: boolean;
  onOpen: (id: string) => void;
  /** Open a smart view (Favorites / Photos / Videos / Documents / Recent). */
  onOpenSmart?: (view: SmartView) => void;
  /** OS file drag hovering a folder tile. */
  onTileDragOver?: (folderId: string | null) => void;
  dropFolderId?: string | null;
  /** Folder menu for channel folders (rename, public, group, delete, customize…). */
  menuEntries: (f: DriveFolder) => MenuEntry[];
  onCustomize: (f: DriveFolder) => void;
  onUpload: () => void;
  onCreateFolder: () => void;
  onCreateSecretFolder?: () => void;
  /** Show the title row with Upload / New folder (desktop). */
  header?: boolean;
  /** Folder whose Customize panel is open (highlighted). */
  selectedId?: string | null;
  /** Open a file from the Recent files rows. */
  onOpenRecent?: (item: DriveItem, list: DriveItem[]) => void;
  /** Context menu for a Recent files row (the row's ⋮ button). */
  onRecentMenu?: (item: DriveItem, e: MouseEvent) => void;
}) {
  const looks = useFolderLooks();
  const crypto = useCrypto();
  const security = useSecurity();
  // Secret folders: their files never show in Recent while locked —
  // on any device, including one where the lock was just discovered.
  const lockedFolderIds = new Set(Object.values(security.folders).filter((f) => f.locked).map((f) => f.folderId));
  // v3.2.0: the one shared Grid/List choice applies to the home too.
  const [viewMode] = useViewMode();
  const list = viewMode === "list";
  const [menu, setMenu] = useState<{ folder: DriveFolder; anchor: { x: number; y: number } } | null>(null);
  const [recents, setRecents] = useState<DriveItem[]>([]);
  const isSaved = (f: DriveFolder) => f.kind === "saved" || f.id === savedId;
  const entries: MenuEntry[] = menu
    ? isSaved(menu.folder)
      ? [{ key: "customize", label: t("drive.look.customize"), icon: <Palette />, onSelect: () => onCustomize(menu.folder) }]
      : menuEntries(menu.folder)
    : [];
  const menuTitle = menu ? (isSaved(menu.folder) ? t("common.savedMessages") : menu.folder.title) : undefined;

  // Recent files rows (demo): the newest few from the Recent smart view.
  // Fails soft — no rows, no section.
  const folderSig = folders.map((f) => f.id).join(",");
  useEffect(() => {
    if (!onOpenRecent) return;
    let alive = true;
    void fetchSmartView("recents", folders, [])
      .then((list) => alive && setRecents(list.slice(0, desktop ? 3 : 2)))
      .catch(() => alive && setRecents([]));
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [folderSig, desktop, !!onOpenRecent]);

  const smart = onOpenSmart
    ? ([
        { view: "photos" as SmartView, label: t("drive.storage.photos"), bg: "#2F6BFF", icon: <FileImage size={20} /> },
        { view: "videos" as SmartView, label: t("drive.storage.videos"), bg: "#7C3AED", icon: <FileVideo size={20} /> },
        { view: "documents" as SmartView, label: t("drive.storage.documents"), bg: "#0891B2", icon: <FileText size={20} /> },
        { view: "favorites" as SmartView, label: t("drive.sidebar.favorites"), bg: "#DB2777", icon: <Star size={20} /> },
      ])
    : [];

  // Skeleton folder cards while the first folder list loads (only the
  // Saved Messages placeholder is present then): the grid keeps its
  // final shape instead of folders popping in and shifting the cards.
  const showSkeleton = !!foldersLoading && folders.length <= 1;
  const skeletonTiles = showSkeleton
    ? Array.from({ length: 6 }, (_, i) => (
        <div key={`sk${i}`} aria-hidden className={cx("nx-ftile", !desktop && "nx-ftile--phone")}>
          <Skeleton className="size-10 !rounded-[12px]" />
          <span className="mt-2.5 flex w-full flex-col">
            <Skeleton className={cx("h-4 w-3/4", !desktop && "min-h-10")} />
            <Skeleton className="mt-1.5 h-3 w-1/3" />
          </span>
        </div>
      ))
    : null;
  const skeletonRows = showSkeleton
    ? Array.from({ length: 5 }, (_, i) => (
        <div key={`sk${i}`} aria-hidden className="flex w-full items-center gap-3.5 rounded-[18px] border border-nx-border-subtle bg-nx-glass p-3.5">
          <Skeleton className="size-11 shrink-0 !rounded-[13px]" />
          <span className="min-w-0 flex-1">
            <Skeleton className="h-4 w-1/2" />
            <Skeleton className="mt-1.5 h-3 w-1/4" />
          </span>
        </div>
      ))
    : null;

  return (
    <div
      // Phone: NOT its own scroller. MobileShell already scrolls this
      // content; a second nested overflow container made iOS repaint
      // the "Folders" heading over the cards while scrolling
      // (owner video 2026-12-17). One scroller, one paint layer.
      className={cx(desktop ? "min-h-0 flex-1 overflow-y-auto px-[22px] pb-8 pt-1" : "nx-home-phone nx-phone-scrollpad")}
      // Desktop: leave room for the docked Customize panel (sample layout).
      style={desktop && selectedId ? { paddingInlineEnd: 340, transition: "padding 180ms var(--nx-ease)" } : undefined}
    >
      {header && (
        <div className="mx-1 mb-2 flex flex-wrap items-end gap-2">
          <div className="min-w-0 flex-1">
            <h1 className="nx-display flex min-w-0 items-baseline gap-2.5 text-[27px] font-bold leading-9 tracking-[-0.4px]">
              <span className="truncate">{t("common.allFolders")}</span>
              <small className="nx-tabular shrink-0 font-sans text-[13px] font-medium tracking-normal text-nx-text3">
                {t("drive.home.folderCount", { count: folders.length })}
              </small>
            </h1>
            <p className="mt-1.5 inline-flex items-center gap-[7px] text-[12px] text-nx-text3">
              <Lock size={14} className="shrink-0 text-nx-accent" aria-hidden />
              {t("drive.home.nothingOpens")}
            </p>
          </div>
          <Button size="sm" variant="secondary" icon={<FolderPlus size={14} />} onClick={onCreateFolder}>
            {t("common.createFolder")}
          </Button>
          {onCreateSecretFolder && (
            <Button size="sm" variant="secondary" icon={<Lock size={14} />} onClick={onCreateSecretFolder}>
              {t("dialogs.createFolder.newSecretFolder")}
            </Button>
          )}
          <Button size="sm" variant="upload" icon={<Upload size={14} />} onClick={onUpload}>
            {t("common.uploadFiles")}
          </Button>
        </div>
      )}

      <SectionHead title={t("drive.home.folders")} right={<ViewModeToggle variant={desktop ? "desktop" : "phone"} />} />
      {list ? (
        <div className={cx("flex flex-col gap-2.5", desktop && "mx-1")}>
          {smart.map((sm) => (
            <button
              key={sm.view}
              type="button"
              onClick={() => onOpenSmart?.(sm.view)}
              aria-label={sm.label}
              className="flex w-full select-none items-center gap-3.5 rounded-[18px] border border-nx-border-subtle bg-nx-glass p-3.5 text-start transition-colors hover:bg-nx-hover active:scale-[0.995]"
            >
              <span aria-hidden className="flex size-11 shrink-0 items-center justify-center rounded-[13px] text-white" style={{ background: sm.bg }}>
                {sm.icon}
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[14.5px] font-semibold leading-5 text-nx-text">{sm.label}</span>
                <span className="mt-0.5 block truncate text-[12px] leading-4 text-nx-text3">{t("drive.home.smartFolder")}</span>
              </span>
            </button>
          ))}
          {folders.map((f) => (
            <FolderRow
              key={f.id}
              folder={f}
              saved={isSaved(f)}
              look={looks.get(f.id)}
              groupColor={isSaved(f) ? undefined : groupOf(f.id)?.color}
              onOpen={() => onOpen(f.id)}
              onMenu={(anchor) => setMenu({ folder: f, anchor })}
              phone={!desktop}
              selected={selectedId === f.id}
              dropActive={dropFolderId === f.id}
              onTileDragOver={onTileDragOver}
              onTileDragLeave={() => onTileDragOver?.(null)}
            />
          ))}
          {skeletonRows}
          {desktop && (
            <div className="flex gap-2.5">
              <button
                type="button"
                onClick={onCreateFolder}
                className="flex flex-1 select-none items-center gap-3.5 rounded-[18px] border border-dashed border-nx-border bg-transparent p-3.5 text-start text-[13px] font-medium text-nx-text2 transition-colors hover:bg-nx-hover"
              >
                <span className="nx-plus-tile">
                  <Plus size={20} />
                </span>
                {t("drive.home.newFolder")}
              </button>
              {onCreateSecretFolder && (
                <button
                  type="button"
                  onClick={onCreateSecretFolder}
                  className="flex flex-1 select-none items-center gap-3.5 rounded-[18px] border border-dashed border-nx-border bg-transparent p-3.5 text-start text-[13px] font-medium text-nx-text2 transition-colors hover:bg-nx-hover"
                >
                  <span className="nx-plus-tile">
                    <Lock size={18} />
                  </span>
                  {t("dialogs.createFolder.newSecretFolder")}
                </button>
              )}
            </div>
          )}
        </div>
      ) : (
      <div
        className={cx("grid", desktop ? "mx-1 gap-3.5" : "gap-3")}
        style={{ gridTemplateColumns: desktop ? "repeat(auto-fill, minmax(205px, 1fr))" : "repeat(2, minmax(0, 1fr))" }}
      >
        {smart.map((s) => (
          <button
            key={s.view}
            type="button"
            onClick={() => onOpenSmart?.(s.view)}
            aria-label={s.label}
            className={cx("nx-ftile", !desktop && "nx-ftile--phone")}
          >
            <span
              aria-hidden
              className="flex size-10 shrink-0 items-center justify-center rounded-[12px] text-white"
              style={{ background: s.bg }}
            >
              {s.icon}
            </span>
            <span className="mt-2.5 flex w-full min-w-0 flex-col">
              <span className={cx("max-w-full truncate text-[14.5px] font-semibold leading-5 text-nx-text", !desktop && "min-h-10")}>{s.label}</span>
              <span className="mt-0.5 truncate text-[12px] leading-4 text-nx-text3">{t("drive.home.smartFolder")}</span>
            </span>
          </button>
        ))}
        {folders.map((f) => (
          <FolderTile
            key={f.id}
            folder={f}
            saved={isSaved(f)}
            look={looks.get(f.id)}
            groupColor={isSaved(f) ? undefined : groupOf(f.id)?.color}
            onOpen={() => onOpen(f.id)}
            onMenu={(anchor) => setMenu({ folder: f, anchor })}
            phone={!desktop}
            selected={selectedId === f.id}
            dropActive={dropFolderId === f.id}
            onTileDragOver={onTileDragOver}
            onTileDragLeave={() => onTileDragOver?.(null)}
            badge={<FolderLockBadge folderId={f.id} />}
          />
        ))}
        {skeletonTiles}
        {desktop && (
          <button type="button" onClick={onCreateFolder} className="nx-ftile nx-ftile--new min-h-[104px] text-[13px]">
            <span className="nx-plus-tile">
              <Plus size={20} />
            </span>
            {t("drive.home.newFolder")}
          </button>
        )}
        {desktop && onCreateSecretFolder && (
          <button type="button" onClick={onCreateSecretFolder} className="nx-ftile nx-ftile--new min-h-[104px] text-[13px]">
            <span className="nx-plus-tile">
              <Lock size={18} />
            </span>
            {t("dialogs.createFolder.newSecretFolder")}
          </button>
        )}
      </div>
      )}

      {recents.some((it) => !lockedFolderIds.has(it.folder_id)) && onOpenRecent && (
        <>
          <SectionHead
            title={t("drive.home.recentFiles")}
            linkLabel={onOpenSmart ? t("drive.home.seeAll") : undefined}
            onLink={onOpenSmart ? () => onOpenSmart("recents") : undefined}
          />
          {/* v3.2.0: Recent files follow the same Grid/List choice. */}
          <div
            className={cx(list ? "flex flex-col gap-2.5" : "grid", desktop && "mx-1", !list && (desktop ? "gap-3.5" : "gap-3"))}
            style={list ? undefined : { gridTemplateColumns: desktop ? "repeat(auto-fill, minmax(205px, 1fr))" : "repeat(2, minmax(0, 1fr))" }}
          >
            {recents.filter((it) => !lockedFolderIds.has(it.folder_id)).map((it) => {
              const tile = RECENT_TILE[it.kind] ?? { bg: "#64748B", Icon: FileIcon };
              const when = recentWhen(it.last_opened ?? it.date);
              const name = displayName(it, crypto);
              return (
                <div
                  key={it.id}
                  role="button"
                  tabIndex={0}
                  aria-label={name}
                  onClick={() => onOpenRecent(it, recents)}
                  onKeyDown={(e) => e.key === "Enter" && onOpenRecent(it, recents)}
                  onContextMenu={(e) => {
                    if (!onRecentMenu) return;
                    e.preventDefault();
                    onRecentMenu(it, e);
                  }}
                  className={cx(
                    "relative flex cursor-pointer select-none rounded-[18px] border border-nx-border-subtle bg-nx-glass p-3.5 text-start transition-colors hover:bg-nx-hover",
                    list ? "items-center gap-3.5" : "flex-col items-start gap-2.5",
                  )}
                >
                  <span
                    aria-hidden
                    className="flex size-11 shrink-0 items-center justify-center rounded-[13px] text-white"
                    style={{ background: tile.bg }}
                  >
                    <tile.Icon size={20} />
                  </span>
                  <span className="min-w-0 flex-1 self-stretch">
                    <span className="flex min-w-0 items-center gap-1.5">
                      <span className="truncate text-[14px] font-semibold leading-5 text-nx-text">{name}</span>
                      <ProtectionBadge item={it} />
                    </span>
                    <span className="nx-tabular mt-0.5 block truncate text-[12px] leading-4 text-nx-text3">
                      {formatBytes(it.size)}
                      {when ? ` · ${when}` : ""}
                    </span>
                  </span>
                  {onRecentMenu && (
                    <span className={list ? undefined : "absolute end-1.5 top-1.5"} onPointerDown={(e) => e.stopPropagation()} onClick={(e) => e.stopPropagation()}>
                      <IconButton
                        label={t("mobile.phoneFiles.actionsFor", { name })}
                        size={36}
                        onClick={(e) => onRecentMenu(it, e)}
                      >
                        <EllipsisVertical size={17} />
                      </IconButton>
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}

      {desktop ? (
        <Menu open={!!menu} onClose={() => setMenu(null)} anchor={menu?.anchor ?? null} header={menuTitle} entries={entries} />
      ) : (
        <ActionSheet open={!!menu} title={menuTitle} entries={entries} onClose={() => setMenu(null)} />
      )}
    </div>
  );
}

export default AllFoldersHome;
