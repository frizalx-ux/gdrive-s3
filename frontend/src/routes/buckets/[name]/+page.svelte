<script lang="ts">
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api, uploadFile, type Listing, type ObjectItem } from '#lib/api.js';
	import { bytes, date } from '#lib/format.js';
	import CopyButton from '#lib/components/app/copy-button.svelte';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Label } from '#lib/components/ui/label/index.js';
	import { Skeleton } from '#lib/components/ui/skeleton/index.js';
	import { Progress } from '#lib/components/ui/progress/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import * as AlertDialog from '#lib/components/ui/alert-dialog/index.js';
	import * as Alert from '#lib/components/ui/alert/index.js';
	import * as Table from '#lib/components/ui/table/index.js';
	import FolderIcon from '@lucide/svelte/icons/folder';
	import FileIcon from '@lucide/svelte/icons/file';
	import UploadIcon from '@lucide/svelte/icons/upload';
	import FolderPlusIcon from '@lucide/svelte/icons/folder-plus';
	import DownloadIcon from '@lucide/svelte/icons/download';
	import EyeIcon from '@lucide/svelte/icons/eye';
	import InfoIcon from '@lucide/svelte/icons/info';
	import Trash2Icon from '@lucide/svelte/icons/trash-2';
	import SearchIcon from '@lucide/svelte/icons/search';
	import AlertTriangleIcon from '@lucide/svelte/icons/triangle-alert';
	import { toast } from 'svelte-sonner';

	const bucket = $derived(page.params.name ?? '');
	const prefix = $derived(page.url.searchParams.get('prefix') ?? '');

	let listing = $state<Listing | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let error = $state('');
	let filter = $state('');
	let fileInput = $state<HTMLInputElement | null>(null);
	let dragDepth = $state(0);
	let folderOpen = $state(false);
	let folderName = $state('');
	let folderError = $state('');
	let creatingFolder = $state(false);
	let toDelete = $state<{ key: string; folder: boolean } | null>(null);
	let deleting = $state(false);
	let toMove = $state<{ key: string; folder: boolean } | null>(null);
	let moveDest = $state('');
	let moving = $state(false);
	let detailItem = $state<ObjectItem | null>(null);

	const dragging = $derived(dragDepth > 0);

	type UploadJob = {
		id: number;
		key: string;
		size: number;
		progress: number;
		state: 'uploading' | 'done' | 'failed';
		error?: string;
		abort?: () => void;
	};
	let uploads = $state<UploadJob[]>([]);
	let nextId = 0;

	const crumbs = $derived.by(() => {
		const parts = prefix.split('/').filter(Boolean);
		return parts.map((p, i) => ({ label: p, prefix: parts.slice(0, i + 1).join('/') + '/' }));
	});

	const currentS3Uri = $derived(`s3://${bucket}/${prefix}`);

	function hrefFor(p: string) {
		const base = `/buckets/${encodeURIComponent(bucket)}`;
		return p ? `${base}?prefix=${encodeURIComponent(p)}` : base;
	}

	async function load() {
		loading = true;
		error = '';
		try {
			listing = await api.get<Listing>(
				`/buckets/${encodeURIComponent(bucket)}/objects?prefix=${encodeURIComponent(prefix)}`
			);
		} catch (e) {
			error = (e as Error).message;
			listing = null;
		} finally {
			loading = false;
		}
	}

	async function loadMore() {
		if (!listing?.next) return;
		loadingMore = true;
		try {
			const more = await api.get<Listing>(
				`/buckets/${encodeURIComponent(bucket)}/objects?prefix=${encodeURIComponent(prefix)}&after=${encodeURIComponent(listing.next)}`
			);
			listing = {
				prefixes: [...listing.prefixes, ...more.prefixes],
				objects: [...listing.objects, ...more.objects],
				truncated: more.truncated,
				next: more.next
			};
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			loadingMore = false;
		}
	}

	$effect(() => {
		void bucket;
		void prefix;
		filter = '';
		load();
	});

	function name(key: string) {
		return key.slice(prefix.length);
	}

	const visibleObjects = $derived((listing?.objects ?? []).filter((o) => o.key !== prefix));
	const totalVisible = $derived((listing?.prefixes.length ?? 0) + visibleObjects.length);

	const filteredPrefixes = $derived.by(() => {
		const q = filter.trim().toLowerCase();
		const list = listing?.prefixes ?? [];
		return q ? list.filter((p) => name(p).toLowerCase().includes(q)) : list;
	});

	const filteredObjects = $derived.by(() => {
		const q = filter.trim().toLowerCase();
		return q ? visibleObjects.filter((o) => name(o.key).toLowerCase().includes(q)) : visibleObjects;
	});

	function startUploads(files: FileList | File[]) {
		const list = Array.from(files);
		if (list.length === 0) return;
		const pending: Promise<void>[] = [];
		for (const file of list) {
			const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
			const job: UploadJob = { id: nextId++, key: prefix + rel, size: file.size, progress: 0, state: 'uploading' };
			uploads = [...uploads, job];
			const { promise, abort } = uploadFile(bucket, job.key, file, (f) => update(job.id, { progress: f }));
			update(job.id, { abort });
			pending.push(
				promise
					.then(() => update(job.id, { state: 'done', progress: 1 }))
					.catch((e) => update(job.id, { state: 'failed', error: (e as Error).message }))
			);
		}
		Promise.allSettled(pending).then(load);
	}

	function update(id: number, patch: Partial<UploadJob>) {
		uploads = uploads.map((u) => (u.id === id ? { ...u, ...patch } : u));
	}

	function onDrop(e: DragEvent) {
		e.preventDefault();
		dragDepth = 0;
		if (e.dataTransfer?.files) startUploads(e.dataTransfer.files);
	}

	async function createFolder(e: SubmitEvent) {
		e.preventDefault();
		const n = folderName.trim().replace(/^\/+|\/+$/g, '');
		if (!n) {
			folderError = 'Enter a folder name.';
			return;
		}
		creatingFolder = true;
		folderError = '';
		try {
			await uploadFile(bucket, `${prefix}${n}/`, new File([], ''), () => {}).promise;
			folderOpen = false;
			folderName = '';
			await goto(hrefFor(`${prefix}${n}/`));
		} catch (err) {
			folderError = (err as Error).message;
		} finally {
			creatingFolder = false;
		}
	}


	type PreviewKind = 'image' | 'video' | 'audio' | 'pdf';

	function previewKind(o: ObjectItem): PreviewKind | null {
		const filename = o.key.split('/').pop() ?? o.key;
		const dot = filename.lastIndexOf('.');
		const ext = dot >= 0 ? filename.slice(dot + 1).toLowerCase() : '';
		const byExt: Record<string, PreviewKind> = {
			jpg: 'image',
			jpeg: 'image',
			png: 'image',
			gif: 'image',
			webp: 'image',
			svg: 'image',
			avif: 'image',
			bmp: 'image',
			ico: 'image',
			mp4: 'video',
			webm: 'video',
			mov: 'video',
			mp3: 'audio',
			ogg: 'audio',
			opus: 'audio',
			wav: 'audio',
			m4a: 'audio',
			flac: 'audio',
			pdf: 'pdf'
		};
		if (byExt[ext]) return byExt[ext];
		const ct = (o.content_type ?? '').split(';')[0].trim().toLowerCase();
		if (ct.startsWith('image/')) return 'image';
		if (ct.startsWith('video/')) return 'video';
		if (ct.startsWith('audio/')) return 'audio';
		if (ct === 'application/pdf') return 'pdf';
		return null;
	}

	let viewerItem = $state<ObjectItem | null>(null);
	let viewerUrl = $state('');
	let viewerKind = $state<PreviewKind | null>(null);

	async function view(o: ObjectItem) {
		const kind = previewKind(o);
		if (!kind) return;
		try {
			const { url } = await api.post<{ url: string }>(
				`/buckets/${encodeURIComponent(bucket)}/preview-link`,
				{ key: o.key }
			);
			viewerKind = kind;
			viewerUrl = url;
			viewerItem = o;
		} catch (e) {
			toast.error((e as Error).message);
		}
	}

	function closeViewer() {
		viewerItem = null;
		viewerUrl = '';
		viewerKind = null;
	}

	async function download(o: ObjectItem) {
		try {
			const { url } = await api.post<{ url: string }>(`/buckets/${encodeURIComponent(bucket)}/download-link`, {
				key: o.key
			});
			window.location.assign(url);
		} catch (e) {
			toast.error((e as Error).message);
		}
	}


	function openMove(key: string, folder: boolean) { toMove = { key, folder }; moveDest = key; }
	async function doMove(overwrite = false) {
		if (!toMove || !moveDest.trim()) return;
		moving = true;
		try {
			const r = await api.post<{ moved: number }>(`/buckets/${encodeURIComponent(bucket)}/move`, { from: toMove.key, to: moveDest.trim(), overwrite });
			toast.success(`Moved ${r.moved} object(s) to ${moveDest.trim()}`);
			toMove = null; await load();
		} catch (e) {
			const msg = (e as Error).message;
			if (!overwrite && msg.includes('already exists') && window.confirm(msg + '\nOverwrite destination?')) { moving = false; return doMove(true); }
			toast.error(msg);
		} finally { moving = false; }
	}

	async function remove() {
		if (!toDelete) return;
		const { key, folder } = toDelete;
		deleting = true;
		try {
			await api.del(`/buckets/${encodeURIComponent(bucket)}/objects?key=${encodeURIComponent(key)}`);
			toast.success(folder ? `Folder ${name(key)} deleted` : `${name(key)} deleted`);
			if (detailItem?.key === key) detailItem = null;
			await load();
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			deleting = false;
			toDelete = null;
		}
	}
</script>

<svelte:head><title>{bucket} · gdrive-s3</title></svelte:head>

<div
	class="min-h-[60vh]"
	role="region"
	aria-label="Bucket contents, drop files here to upload"
	ondragenter={(e) => {
		e.preventDefault();
		dragDepth += 1;
	}}
	ondragover={(e) => {
		e.preventDefault();
	}}
	ondragleave={() => {
		dragDepth = Math.max(0, dragDepth - 1);
	}}
	ondrop={onDrop}
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<nav aria-label="Path" class="text-muted-foreground flex flex-wrap items-center gap-1 text-sm">
			<a
				href="/buckets"
				class="hover:text-foreground focus-visible:ring-ring inline-flex min-h-9 items-center rounded-xs px-1 focus-visible:ring-2 focus-visible:outline-none md:min-h-0"
			>
				Buckets
			</a>
			<span aria-hidden="true">/</span>
			<a
				href={hrefFor('')}
				class="hover:text-foreground focus-visible:ring-ring inline-flex min-h-9 items-center rounded-xs px-1 font-mono focus-visible:ring-2 focus-visible:outline-none md:min-h-0"
			>
				{bucket}
			</a>
			{#each crumbs as c (c.prefix)}
				<span aria-hidden="true">/</span>
				<a
					href={hrefFor(c.prefix)}
					class="hover:text-foreground focus-visible:ring-ring inline-flex min-h-9 items-center rounded-xs px-1 font-mono break-all focus-visible:ring-2 focus-visible:outline-none md:min-h-0"
				>
					{c.label}
				</a>
			{/each}
		</nav>
		<CopyButton value={currentS3Uri} label="S3 URI" buttonLabel="Copy URI" variant="ghost" size="xs" />
	</div>

	<div class="mt-3 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
		<h1 class="font-mono text-xl font-semibold tracking-tight break-all sm:text-2xl">
			{crumbs.at(-1)?.label ?? bucket}
		</h1>
		<div class="flex flex-wrap gap-2">
			<Button variant="outline" onclick={() => (folderOpen = true)}>
				<FolderPlusIcon class="size-4" aria-hidden="true" />
				New folder
			</Button>
			<Button variant="brand" onclick={() => fileInput?.click()}>
				<UploadIcon class="size-4" aria-hidden="true" />
				Upload files
			</Button>
			<input
				bind:this={fileInput}
				type="file"
				multiple
				class="hidden"
				onchange={(e) => {
					const input = e.currentTarget as HTMLInputElement;
					if (input.files) startUploads(input.files);
					input.value = '';
				}}
			/>
		</div>
	</div>

	{#if dragging}
		<div
			class="border-brand bg-brand/10 text-foreground mt-4 flex items-center justify-center gap-2 rounded-lg border-2 border-dashed px-4 py-5 text-sm font-medium"
			role="status"
		>
			<UploadIcon class="text-brand size-4" aria-hidden="true" />
			<span>Drop files to upload to <code class="font-mono">{currentS3Uri}</code></span>
		</div>
	{/if}

	{#if uploads.length > 0}
		<section class="bg-card mt-4 rounded-lg border p-3.5" aria-label="Uploads">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<p class="text-sm font-medium tabular-nums">
					Uploads: {uploads.filter((u) => u.state === 'done').length} of {uploads.length} complete
				</p>
				<Button
					variant="ghost"
					size="xs"
					onclick={() => (uploads = uploads.filter((u) => u.state === 'uploading'))}
				>
					Clear finished
				</Button>
			</div>
			<ul class="mt-3 space-y-2.5">
				{#each uploads as u (u.id)}
					<li class="text-sm">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<span class="min-w-0 flex-1 truncate font-mono text-xs">{u.key}</span>
							<div class="flex shrink-0 items-center gap-2 text-xs tabular-nums">
								{#if u.state === 'uploading'}
									<span class="text-muted-foreground">{Math.round(u.progress * 100)}% of {bytes(u.size)}</span>
									<Button variant="ghost" size="xs" onclick={() => u.abort?.()}>Cancel</Button>
								{:else if u.state === 'done'}
									<span class="text-brand font-medium">Uploaded</span>
								{:else}
									<span class="text-destructive">Failed: {u.error}</span>
								{/if}
							</div>
						</div>
						{#if u.state === 'uploading'}
							<Progress value={u.progress * 100} class="mt-1.5" />
						{/if}
					</li>
				{/each}
			</ul>
		</section>
	{/if}

	{#if !loading && !error && totalVisible > 0}
		<div class="mt-5 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
			<div class="relative w-full sm:max-w-xs">
				<SearchIcon
					class="text-muted-foreground pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2"
					aria-hidden="true"
				/>
				<Label for="object-filter" class="sr-only">Filter objects in this folder</Label>
				<Input id="object-filter" bind:value={filter} placeholder="Filter in this view..." class="pl-9" />
			</div>
			<p class="text-muted-foreground text-xs tabular-nums">
				{listing?.prefixes.length ?? 0} {(listing?.prefixes.length ?? 0) === 1 ? 'folder' : 'folders'},
				{visibleObjects.length} {visibleObjects.length === 1 ? 'file' : 'files'}
				{#if listing?.truncated}(more available){/if}
			</p>
		</div>
	{/if}

	<div class="mt-4">
		{#if loading}
			<div class="space-y-2.5" aria-busy="true" aria-label="Loading objects">
				<Skeleton class="h-12 w-full rounded-lg" />
				<Skeleton class="h-12 w-full rounded-lg" />
				<Skeleton class="h-12 w-full rounded-lg" />
			</div>
		{:else if error}
			<Alert.Root variant="destructive">
				<AlertTriangleIcon class="size-4" aria-hidden="true" />
				<Alert.Title>Could not list this {prefix ? 'folder' : 'bucket'}</Alert.Title>
				<Alert.Description>
					<p>{error}</p>
					<Button variant="outline" size="sm" class="mt-3" onclick={load}>Retry</Button>
				</Alert.Description>
			</Alert.Root>
		{:else if listing && totalVisible === 0}
			<div
				class={[
					'bg-card rounded-lg border border-dashed p-8 text-center sm:p-10',
					dragging && 'border-brand bg-brand/5'
				]}
			>
				<p class="font-medium">{prefix ? 'This folder is empty' : 'This bucket is empty'}</p>
				<p class="text-muted-foreground mt-1 text-sm">
					Drop files anywhere on this page, upload from your device, or push objects with any S3 client.
				</p>
				<Button variant="brand" class="mt-4" onclick={() => fileInput?.click()}>Choose files to upload</Button>
			</div>
		{:else if listing && filteredPrefixes.length === 0 && filteredObjects.length === 0}
			<div class="bg-card rounded-lg border border-dashed p-8 text-center">
				<p class="font-medium">No items match "{filter}"</p>
				<p class="text-muted-foreground mt-1 text-sm">
					This filter checks currently loaded items in <code class="font-mono text-xs">{prefix || '/'}</code>.
				</p>
				<Button variant="outline" size="sm" class="mt-3" onclick={() => (filter = '')}>Clear filter</Button>
			</div>
		{:else if listing}
			<!-- Desktop and tablet table -->
			<div
				class={[
					'bg-card hidden overflow-x-auto rounded-lg border md:block',
					dragging && 'border-brand ring-brand/30 ring-2'
				]}
			>
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Name</Table.Head>
							<Table.Head class="text-right">Size</Table.Head>
							<Table.Head class="hidden lg:table-cell">Type</Table.Head>
							<Table.Head>Modified</Table.Head>
							<Table.Head class="text-right">Actions</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each filteredPrefixes as p (p)}
							<Table.Row>
								<Table.Cell>
									<a
										href={hrefFor(p)}
										class="focus-visible:ring-ring inline-flex items-center gap-2 rounded-xs font-mono font-medium underline-offset-4 hover:underline focus-visible:ring-2 focus-visible:outline-none"
									>
										<FolderIcon class="text-brand size-4 shrink-0" aria-hidden="true" />
										<span class="break-all">{name(p)}</span>
									</a>
								</Table.Cell>
								<Table.Cell class="text-muted-foreground text-right">Folder</Table.Cell>
								<Table.Cell class="hidden lg:table-cell"></Table.Cell>
								<Table.Cell></Table.Cell>
								<Table.Cell class="text-right">
									<Button variant="ghost" size="sm" onclick={() => openMove(p, true)}>Move</Button>
									<Button variant="destructive-ghost" size="sm" onclick={() => (toDelete = { key: p, folder: true })}>
										Delete
									</Button>
								</Table.Cell>
							</Table.Row>
						{/each}
						{#each filteredObjects as o (o.key)}
							<Table.Row>
								<Table.Cell class="max-w-md">
									<button
										type="button"
										class="focus-visible:ring-ring inline-flex max-w-full items-center gap-2 rounded-xs text-left font-mono hover:underline underline-offset-4 focus-visible:ring-2 focus-visible:outline-none"
										onclick={() => (previewKind(o) ? view(o) : (detailItem = o))}
									>
										<FileIcon class="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
										<span class="truncate" title={o.key}>{name(o.key)}</span>
									</button>
								</Table.Cell>
								<Table.Cell class="text-right whitespace-nowrap tabular-nums">{bytes(o.size)}</Table.Cell>
								<Table.Cell class="text-muted-foreground hidden max-w-[12rem] truncate lg:table-cell" title={o.content_type}>
									{o.content_type}
								</Table.Cell>
								<Table.Cell class="text-muted-foreground whitespace-nowrap">{date(o.last_modified)}</Table.Cell>
								<Table.Cell class="text-right">
									<div class="inline-flex items-center justify-end gap-1">
										{#if previewKind(o)}
										<Button variant="ghost" size="sm" onclick={() => view(o)}>
											<EyeIcon class="size-4" aria-hidden="true" />
											View
										</Button>
									{/if}
									<Button variant="ghost" size="sm" onclick={() => download(o)}>Download</Button>
									<Button variant="ghost" size="sm" onclick={() => openMove(o.key, false)}>Move</Button>
										<Button
											variant="ghost"
											size="icon-sm"
											onclick={() => (detailItem = o)}
											aria-label="Details for {name(o.key)}"
										>
											<InfoIcon class="size-4" aria-hidden="true" />
										</Button>
										<Button
											variant="destructive-ghost"
											size="sm"
											onclick={() => (toDelete = { key: o.key, folder: false })}
										>
											Delete
										</Button>
									</div>
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			</div>

			<!-- Mobile stacked card list -->
			<ul class="space-y-2.5 md:hidden">
				{#each filteredPrefixes as p (p)}
					<li class="bg-card flex items-center justify-between gap-2 rounded-lg border p-3.5">
						<a
							href={hrefFor(p)}
							class="focus-visible:ring-ring inline-flex min-h-11 min-w-0 flex-1 items-center gap-2.5 rounded-xs font-mono text-sm font-medium focus-visible:ring-2 focus-visible:outline-none"
						>
							<FolderIcon class="text-brand size-4 shrink-0" aria-hidden="true" />
							<span class="break-all">{name(p)}</span>
						</a>
						<Button
							variant="destructive-ghost"
							size="icon-sm"
							onclick={() => (toDelete = { key: p, folder: true })}
							aria-label="Delete folder {name(p)}"
						>
							<Trash2Icon class="size-4" aria-hidden="true" />
						</Button>
					</li>
				{/each}
				{#each filteredObjects as o (o.key)}
					<li class="bg-card rounded-lg border p-3.5">
						<button
							type="button"
							class="focus-visible:ring-ring flex w-full items-start gap-2.5 rounded-xs text-left focus-visible:ring-2 focus-visible:outline-none"
							onclick={() => (previewKind(o) ? view(o) : (detailItem = o))}
						>
							<FileIcon class="text-muted-foreground mt-0.5 size-4 shrink-0" aria-hidden="true" />
							<div class="min-w-0 flex-1">
								<p class="font-mono text-sm font-medium break-all">{name(o.key)}</p>
								<p class="text-muted-foreground mt-1 text-xs tabular-nums">
									{bytes(o.size)} · {date(o.last_modified)}
								</p>
							</div>
						</button>
						<div class="mt-3 flex items-center gap-2 border-t pt-2.5">
							{#if previewKind(o)}
							<Button variant="outline" size="sm" class="flex-1" onclick={() => view(o)}>
								<EyeIcon class="size-3.5" aria-hidden="true" />
								View
							</Button>
						{/if}
						<Button variant="outline" size="sm" class="flex-1" onclick={() => download(o)}>
								<DownloadIcon class="size-3.5" aria-hidden="true" />
								Download
							</Button>
							<Button variant="ghost" size="sm" onclick={() => (detailItem = o)}>
								<InfoIcon class="size-3.5" aria-hidden="true" />
								Details
							</Button>
							<Button
								variant="destructive-ghost"
								size="icon-sm"
								onclick={() => (toDelete = { key: o.key, folder: false })}
								aria-label="Delete {name(o.key)}"
							>
								<Trash2Icon class="size-4" aria-hidden="true" />
							</Button>
						</div>
					</li>
				{/each}
			</ul>

			{#if listing.truncated}
				<div class="mt-4 text-center">
					<Button variant="outline" onclick={loadMore} disabled={loadingMore}>
						{loadingMore ? 'Loading…' : 'Load more objects'}
					</Button>
				</div>
			{/if}
		{/if}
	</div>
</div>

<!-- Object detail dialog -->
<Dialog.Root open={detailItem !== null} onOpenChange={(o) => !o && (detailItem = null)}>
	<Dialog.Content class="sm:max-w-lg">
		{#if detailItem}
			{@const item = detailItem}
			{@const metaEntries = Object.entries(item.metadata ?? {})}
			<Dialog.Header>
				<Dialog.Title class="pr-8 font-mono text-base break-all">{name(item.key)}</Dialog.Title>
				<Dialog.Description>Object properties stored in SQLite index.</Dialog.Description>
			</Dialog.Header>
			<dl class="space-y-3 text-sm">
				<div class="space-y-1">
					<dt class="text-muted-foreground text-xs">Full key</dt>
					<dd class="flex items-center gap-2">
						<code class="bg-muted min-w-0 flex-1 rounded-md border px-2.5 py-1.5 font-mono text-xs break-all select-all">
							{item.key}
						</code>
						<CopyButton value={item.key} label="Object key" iconOnly />
					</dd>
				</div>
				<div class="space-y-1">
					<dt class="text-muted-foreground text-xs">S3 URI</dt>
					<dd class="flex items-center gap-2">
						<code class="bg-muted min-w-0 flex-1 rounded-md border px-2.5 py-1.5 font-mono text-xs break-all select-all">
							s3://{bucket}/{item.key}
						</code>
						<CopyButton value={`s3://${bucket}/${item.key}`} label="S3 URI" iconOnly />
					</dd>
				</div>
				<div class="grid grid-cols-2 gap-3">
					<div>
						<dt class="text-muted-foreground text-xs">Size</dt>
						<dd class="mt-0.5 font-medium tabular-nums">
							{bytes(item.size)}
							<span class="text-muted-foreground block text-xs font-normal">{item.size.toLocaleString()} B</span>
						</dd>
					</div>
					<div>
						<dt class="text-muted-foreground text-xs">Last modified</dt>
						<dd class="mt-0.5">{date(item.last_modified)}</dd>
					</div>
				</div>
				<div class="space-y-1">
					<dt class="text-muted-foreground text-xs">Content type</dt>
					<dd class="font-mono text-xs break-all">{item.content_type}</dd>
				</div>
				<div class="space-y-1">
					<dt class="text-muted-foreground text-xs">ETag</dt>
					<dd class="flex items-center gap-2">
						<code class="bg-muted min-w-0 flex-1 rounded-md border px-2.5 py-1.5 font-mono text-xs break-all select-all">
							{item.etag}
						</code>
						<CopyButton value={item.etag} label="ETag" iconOnly />
					</dd>
				</div>
				{#if metaEntries.length > 0}
					<div class="space-y-1.5 border-t pt-3">
						<dt class="text-muted-foreground text-xs">User metadata</dt>
						<dd class="bg-muted/50 divide-y rounded-md border text-xs">
							{#each metaEntries as [k, v] (k)}
								<div class="grid grid-cols-1 gap-1 px-2.5 py-1.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
									<span class="text-muted-foreground font-mono break-all">{k}</span>
									<span class="font-mono break-all">{v}</span>
								</div>
							{/each}
						</dd>
					</div>
				{/if}
			</dl>
			<Dialog.Footer class="gap-2">
				<Button
					variant="destructive-ghost"
					onclick={() => (toDelete = { key: item.key, folder: false })}
				>
					Delete
				</Button>
				<Button variant="brand" onclick={() => download(item)}>
					<DownloadIcon class="size-4" aria-hidden="true" />
					Download
				</Button>
			</Dialog.Footer>
		{/if}
	</Dialog.Content>
</Dialog.Root>

<!-- Media preview dialog -->
<Dialog.Root open={viewerItem !== null} onOpenChange={(o) => !o && closeViewer()}>
	<Dialog.Content class="sm:max-w-3xl">
		{#if viewerItem && viewerUrl && viewerKind}
			{@const item = viewerItem}
			<Dialog.Header>
				<Dialog.Title class="pr-8 font-mono text-base break-all">{name(item.key)}</Dialog.Title>
				<Dialog.Description>{bytes(item.size)} · {item.content_type}</Dialog.Description>
			</Dialog.Header>
			<div class="flex items-center justify-center">
				{#if viewerKind === 'image'}
					<img src={viewerUrl} alt={name(item.key)} class="max-h-[70vh] max-w-full rounded-md object-contain" />
				{:else if viewerKind === 'video'}
					<!-- svelte-ignore a11y_media_has_caption -->
					<video src={viewerUrl} controls class="max-h-[70vh] w-full rounded-md bg-black"></video>
				{:else if viewerKind === 'audio'}
					<audio src={viewerUrl} controls class="w-full"></audio>
				{:else if viewerKind === 'pdf'}
					<iframe src={viewerUrl} title={name(item.key)} class="h-[70vh] w-full rounded-md border"></iframe>
				{/if}
			</div>
			<Dialog.Footer class="gap-2">
				<Button variant="brand" onclick={() => download(item)}>
					<DownloadIcon class="size-4" aria-hidden="true" />
					Download
				</Button>
			</Dialog.Footer>
		{/if}
	</Dialog.Content>
</Dialog.Root>

<Dialog.Root
	bind:open={folderOpen}
	onOpenChange={(o) => {
		if (!o) folderError = '';
	}}
>
	<Dialog.Content>
		<form onsubmit={createFolder} class="space-y-4" novalidate>
			<Dialog.Header>
				<Dialog.Title>New folder</Dialog.Title>
				<Dialog.Description>
					S3 has no real directories. This creates an empty <code class="font-mono text-xs">name/</code> marker object.
				</Dialog.Description>
			</Dialog.Header>
			<div class="space-y-2">
				<Label for="folder-name">Folder name</Label>
				<Input
					id="folder-name"
					bind:value={folderName}
					placeholder="archives"
					class="font-mono"
					aria-invalid={folderError ? true : undefined}
					aria-describedby={folderError ? 'folder-create-error' : undefined}
				/>
				{#if folderError}
					<p id="folder-create-error" class="text-destructive text-sm" role="alert">{folderError}</p>
				{/if}
			</div>
			<Dialog.Footer>
				<Button type="button" variant="outline" onclick={() => (folderOpen = false)}>Cancel</Button>
				<Button type="submit" variant="brand" disabled={creatingFolder}>
					{creatingFolder ? 'Creating…' : 'Create folder'}
				</Button>
			</Dialog.Footer>
		</form>
	</Dialog.Content>
</Dialog.Root>


<Dialog.Root open={toMove !== null} onOpenChange={(o) => !o && (toMove = null)}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header><Dialog.Title>Move / rename {toMove?.folder ? 'folder' : 'object'}</Dialog.Title></Dialog.Header>
		<div class="space-y-2">
			<Label for="move-dest">Destination key{toMove?.folder ? ' (folder prefix)' : ''}</Label>
			<Input id="move-dest" bind:value={moveDest} class="font-mono" />
			<p class="text-muted-foreground text-xs">From <span class="font-mono break-all">{toMove?.key}</span>. Existing destinations ask before overwriting.</p>
		</div>
		<Dialog.Footer>
			<Button type="button" variant="outline" onclick={() => (toMove = null)}>Cancel</Button>
			<Button type="button" variant="brand" disabled={moving || !moveDest.trim()} onclick={() => doMove()}>{moving ? 'Moving…' : 'Move'}</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<AlertDialog.Root open={toDelete !== null} onOpenChange={(o) => !o && (toDelete = null)}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Delete {toDelete?.folder ? 'folder' : 'object'}?</AlertDialog.Title>
			<AlertDialog.Description>
				<span class="font-mono break-all">{toDelete?.key}</span>
				{toDelete?.folder
					? ' and every object under it will be removed from Google Drive.'
					: ' will be removed from Google Drive.'}
				This cannot be undone.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={deleting}>Keep it</AlertDialog.Cancel>
			<AlertDialog.Action variant="destructive" disabled={deleting} onclick={remove}>
				{deleting ? 'Deleting…' : 'Delete'}
			</AlertDialog.Action>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
