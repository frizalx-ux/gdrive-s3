<script lang="ts">
	import './layout.css';
	import favicon from '#lib/assets/favicon.svg';
	import type { LayoutProps } from './$types';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { ModeWatcher, toggleMode, mode } from 'mode-watcher';
	import { Toaster } from '#lib/components/ui/sonner/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Alert, AlertTitle, AlertDescription } from '#lib/components/ui/alert/index.js';
	import { getToken } from '#lib/api.js';
	import { auth } from '#lib/auth.svelte.js';
	import LayoutGridIcon from '@lucide/svelte/icons/layout-grid';
	import FolderArchiveIcon from '@lucide/svelte/icons/folder-archive';
	import HardDriveIcon from '@lucide/svelte/icons/hard-drive';
	import KeyRoundIcon from '@lucide/svelte/icons/key-round';
	import SlidersHorizontalIcon from '@lucide/svelte/icons/sliders-horizontal';
	import ShieldIcon from '@lucide/svelte/icons/shield';
	import SunIcon from '@lucide/svelte/icons/sun';
	import MoonIcon from '@lucide/svelte/icons/moon';
	import LogOutIcon from '@lucide/svelte/icons/log-out';
	import InfoIcon from '@lucide/svelte/icons/info';
	import { cn } from '#lib/utils.js';

	let { children }: LayoutProps = $props();

	const baseNav = [
		{ href: '/', label: 'Overview', shortLabel: 'Overview', icon: LayoutGridIcon },
		{ href: '/buckets', label: 'Buckets', shortLabel: 'Buckets', icon: FolderArchiveIcon },
		{ href: '/accounts', label: 'Drive accounts', shortLabel: 'Accounts', icon: HardDriveIcon },
		{ href: '/keys', label: 'Access keys', shortLabel: 'Keys', icon: KeyRoundIcon },
		{ href: '/settings', label: 'Settings', shortLabel: 'Settings', icon: SlidersHorizontalIcon }
	];

	const nav = $derived(
		auth.user?.role === 'admin'
			? [...baseNav, { href: '/admin', label: 'Admin', shortLabel: 'Admin', icon: ShieldIcon }]
			: baseNav
	);

	const isPublic = $derived(page.url.pathname === '/login' || page.url.pathname === '/privacy' || page.url.pathname === '/auth/callback');
	const authed = $derived(isPublic || !!getToken());

	$effect(() => {
		if (!isPublic && !getToken()) {
			goto('/login');
		} else if (!isPublic && getToken() && !auth.user && !auth.loading) {
			auth.ensureLoaded().then((u) => {
				if (!u && !isPublic) goto('/login');
			});
		}
	});

	function active(href: string) {
		const p = page.url.pathname;
		return href === '/' ? p === '/' : p === href || p.startsWith(href + '/');
	}

	function signOut() {
		auth.clear();
		goto('/login');
	}
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
	<title>gdrive-s3 console</title>
</svelte:head>

<ModeWatcher />
<Toaster richColors={false} position="bottom-right" offset="76px" />

{#if isPublic}
	{@render children()}
{:else if authed}
	<div class="min-h-dvh">
		<a
			href="#main-content"
			class="bg-card text-foreground focus-visible:ring-ring sr-only fixed top-2 left-2 z-50 rounded-md border px-3 py-2 text-sm font-medium shadow-sm focus:not-sr-only focus:outline-none focus-visible:ring-2"
		>
			Skip to main content
		</a>

		<header class="bg-card/95 sticky top-0 z-30 border-b backdrop-blur-xs">
			<div class="mx-auto flex h-13 max-w-6xl items-center gap-3 px-4 sm:px-6 md:h-14 lg:gap-4">
				<a
					href="/"
					class="focus-visible:ring-ring inline-flex min-h-11 shrink-0 items-center gap-2 rounded-md font-mono text-sm font-medium tracking-tight whitespace-nowrap focus-visible:ring-2 focus-visible:outline-none md:min-h-8"
				>
					<span class="inline-flex items-center gap-0.5" aria-hidden="true">
						<span class="bg-brand h-3.5 w-2 rounded-[2px]"></span>
						<span class="bg-other-usage h-3.5 w-1.5 rounded-[2px]"></span>
						<span class="bg-muted border-foreground/25 h-3.5 w-1.5 rounded-[2px] border"></span>
					</span>
					<span>gdrive-s3</span>
				</a>

				<nav class="hidden h-full items-center gap-0.5 md:flex lg:gap-1" aria-label="Primary">
					{#each nav as item (item.href)}
						{@const isCurrent = active(item.href)}
						<a
							href={item.href}
							aria-current={isCurrent ? 'page' : undefined}
							class={cn(
								'focus-visible:ring-ring relative inline-flex h-full shrink-0 items-center px-2.5 text-sm whitespace-nowrap transition-colors focus-visible:ring-2 focus-visible:outline-none focus-visible:ring-inset lg:px-3',
								isCurrent ? 'text-foreground font-medium' : 'text-muted-foreground hover:text-foreground'
							)}
						>
							{item.label}
							{#if isCurrent}
								<span class="bg-brand absolute inset-x-2 bottom-0 h-0.5 rounded-t-sm lg:inset-x-2.5" aria-hidden="true"></span>
							{/if}
						</a>
					{/each}
				</nav>

				<div class="ml-auto flex min-w-0 shrink-0 items-center gap-1.5">
					{#if auth.user}
						<div class="hidden items-center gap-1.5 sm:flex">
							<span class="text-muted-foreground max-w-44 truncate text-xs" title={auth.user.email}>
								{auth.user.email}
							</span>
							{#if auth.user.role === 'admin'}
								<Badge variant="outline" class="border-brand/40 text-brand text-[10px]">admin</Badge>
							{/if}
						</div>
					{/if}
					<Button
						variant="ghost"
						size="icon"
						onclick={toggleMode}
						aria-label="Switch to {mode.current === 'dark' ? 'light' : 'dark'} theme"
					>
						{#if mode.current === 'dark'}
							<SunIcon class="size-4" aria-hidden="true" />
						{:else}
							<MoonIcon class="size-4" aria-hidden="true" />
						{/if}
					</Button>
					<Button variant="ghost" size="sm" onclick={signOut} class="gap-1.5 text-muted-foreground hover:text-foreground">
						<LogOutIcon class="size-4" aria-hidden="true" />
						<span class="hidden lg:inline">Sign out</span>
						<span class="sr-only lg:hidden">Sign out</span>
					</Button>
				</div>
			</div>
		</header>

		<main id="main-content" class="mx-auto max-w-6xl px-4 pt-5 pb-24 sm:px-6 sm:pt-7 md:pt-8 md:pb-12">
			<Alert class="mb-5 border-amber-500/50 bg-amber-50 text-amber-900 dark:bg-amber-500/10 dark:text-amber-100">
				<InfoIcon aria-hidden="true" />
				<AlertTitle>Test phase</AlertTitle>
				<AlertDescription class="text-amber-800 dark:text-amber-200/90">
					This app is still in test phase. Each account is limited to 3 connected Google Drive
					accounts and 1 TB of data transfer per month. Limits may change as testing progresses.
				</AlertDescription>
			</Alert>

			{@render children()}

			<footer class="text-muted-foreground mt-12 flex flex-wrap items-center gap-x-3 gap-y-1 border-t pt-4 text-xs">
				<span>gdrive-s3 is free software under the AGPL-3.0.</span>
				<a
					href="https://github.com/Solusi-Koding/gdrive-s3"
					target="_blank"
					rel="noopener noreferrer"
					class="hover:text-foreground focus-visible:ring-ring rounded-sm underline underline-offset-2 focus-visible:ring-2 focus-visible:outline-none"
				>
					Source code
				</a>
			</footer>
		</main>

		<nav
			class="bg-card/95 fixed inset-x-0 bottom-0 z-30 border-t pb-[env(safe-area-inset-bottom)] backdrop-blur-xs md:hidden"
			aria-label="Primary mobile"
		>
			<div class={cn('grid', nav.length === 6 ? 'grid-cols-6' : 'grid-cols-5')}>
				{#each nav as item (item.href)}
					{@const isCurrent = active(item.href)}
					{@const Icon = item.icon}
					<a
						href={item.href}
						aria-current={isCurrent ? 'page' : undefined}
						class={cn(
							'focus-visible:ring-ring relative flex min-h-14 flex-col items-center justify-center gap-1 px-1 py-1.5 text-[11px] leading-none transition-colors focus-visible:ring-2 focus-visible:outline-none focus-visible:ring-inset',
							isCurrent ? 'text-foreground font-medium' : 'text-muted-foreground hover:text-foreground'
						)}
					>
						{#if isCurrent}
							<span class="bg-brand absolute top-0 inset-x-3 h-0.5 rounded-b-sm" aria-hidden="true"></span>
						{/if}
						<Icon class={cn('size-4', isCurrent ? 'text-brand' : 'text-current')} aria-hidden="true" />
						<span class="truncate">{item.shortLabel}</span>
					</a>
				{/each}
			</div>
		</nav>
	</div>
{/if}
