<script lang="ts">
	import { api, type AdminStats, type AdminUser } from '#lib/api.js';
	import { auth } from '#lib/auth.svelte.js';
	import { bytes, date } from '#lib/format.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Label } from '#lib/components/ui/label/index.js';
	import { Skeleton } from '#lib/components/ui/skeleton/index.js';
	import * as Alert from '#lib/components/ui/alert/index.js';
	import * as AlertDialog from '#lib/components/ui/alert-dialog/index.js';
	import * as Table from '#lib/components/ui/table/index.js';
	import SearchIcon from '@lucide/svelte/icons/search';
	import AlertTriangleIcon from '@lucide/svelte/icons/triangle-alert';
	import { toast } from 'svelte-sonner';

	let stats = $state<AdminStats | null>(null);
	let users = $state<AdminUser[]>([]);
	let loading = $state(true);
	let error = $state('');
	let query = $state('');
	let pendingToggle = $state<AdminUser | null>(null);
	let pendingRemove = $state<AdminUser | null>(null);
	let removing = $state(false);
	let newEmail = $state('');
	let newName = $state('');
	let newRole = $state<'user' | 'admin'>('user');
	let newPassword = $state('');
	let creating = $state(false);
	let limAccounts = $state('');
	let limBuckets = $state('');
	let limKeys = $state('');
	let limBandwidthGb = $state('');
	let updating = $state(false);

	async function load() {
		loading = true;
		error = '';
		try {
			await auth.ensureLoaded();
			if (auth.user?.role !== 'admin') {
				error = 'Platform administrator access is required to view this page.';
				loading = false;
				return;
			}
			[stats, users] = await Promise.all([
				api.get<AdminStats>('/admin/stats'),
				api.get<AdminUser[]>('/admin/users')
			]);
			const lim = await api.get<{
				max_accounts: number | null;
				max_buckets: number | null;
				max_keys: number | null;
				bandwidth_monthly_bytes: number | null;
			}>('/admin/limits');
			limAccounts = lim.max_accounts?.toString() ?? '';
			limBuckets = lim.max_buckets?.toString() ?? '';
			limKeys = lim.max_keys?.toString() ?? '';
			limBandwidthGb =
				lim.bandwidth_monthly_bytes != null
					? Math.round(lim.bandwidth_monthly_bytes / 1073741824).toString()
					: '';
		} catch (e) {
			error = (e as Error).message;
		} finally {
			loading = false;
		}
	}
	load();

	const filtered = $derived.by(() => {
		const q = query.trim().toLowerCase();
		if (!q) return users;
		return users.filter(
			(u) => u.email.toLowerCase().includes(q) || u.name.toLowerCase().includes(q)
		);
	});

	async function toggleDisabled(u: AdminUser) {
		updating = true;
		try {
			await api.patch(`/admin/users/${encodeURIComponent(u.id)}`, {
				disabled: !u.disabled
			});
			users = users.map((x) => (x.id === u.id ? { ...x, disabled: !u.disabled } : x));
			toast.success(u.disabled ? `${u.email} re-enabled` : `${u.email} disabled`);
			stats = await api.get<AdminStats>('/admin/stats');
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			updating = false;
			pendingToggle = null;
		}
	}

	async function removeUser(u: AdminUser) {
		removing = true;
		try {
			await api.del(`/admin/users/${encodeURIComponent(u.id)}`);
			users = users.filter((x) => x.id !== u.id);
			toast.success(`${u.email} removed`);
			stats = await api.get<AdminStats>('/admin/stats');
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			removing = false;
			pendingRemove = null;
		}
	}

	async function createUser(e: SubmitEvent) {
		e.preventDefault();
		creating = true;
		try {
			await api.post('/admin/users', {
				email: newEmail.trim(),
				name: newName.trim() || undefined,
				role: newRole,
				password: newPassword || undefined
			});
			toast.success(`User ${newEmail.trim()} added`);
			newEmail = '';
			newName = '';
			newRole = 'user';
			newPassword = '';
			users = await api.get<AdminUser[]>('/admin/users');
			stats = await api.get<AdminStats>('/admin/stats');
		} catch (err) {
			toast.error((err as Error).message);
		} finally {
			creating = false;
		}
	}

	async function saveLimits(e: SubmitEvent) {
		e.preventDefault();
		const num = (s: string) => {
			const n = parseInt(s, 10);
			return Number.isFinite(n) && n > 0 ? n : null;
		};
		const bwGb = num(limBandwidthGb);
		try {
			const lim = await api.put<{
				max_accounts: number | null;
				max_buckets: number | null;
				max_keys: number | null;
				bandwidth_monthly_bytes: number | null;
			}>('/admin/limits', {
				max_accounts: num(limAccounts),
				max_buckets: num(limBuckets),
				max_keys: num(limKeys),
				bandwidth_monthly_bytes: bwGb === null ? null : bwGb * 1073741824
			});
			limAccounts = lim.max_accounts?.toString() ?? '';
			limBuckets = lim.max_buckets?.toString() ?? '';
			limKeys = lim.max_keys?.toString() ?? '';
			limBandwidthGb =
				lim.bandwidth_monthly_bytes != null
					? Math.round(lim.bandwidth_monthly_bytes / 1073741824).toString()
					: '';
			toast.success('Tenant limits saved');
		} catch (err) {
			toast.error((err as Error).message);
		}
	}
</script>

<svelte:head><title>Admin · gdrive-s3</title></svelte:head>

<div class="space-y-1">
	<h1 class="text-xl font-semibold tracking-tight sm:text-2xl">Platform admin</h1>
	<p class="text-muted-foreground text-sm">Overview of all tenant accounts, buckets, and connected Drive pools.</p>
</div>

{#if loading}
	<div class="mt-6 space-y-4" aria-busy="true" aria-label="Loading platform admin">
		<div class="grid gap-3 sm:grid-cols-3">
			<Skeleton class="h-24 w-full rounded-lg" />
			<Skeleton class="h-24 w-full rounded-lg" />
			<Skeleton class="h-24 w-full rounded-lg" />
		</div>
		<Skeleton class="h-48 w-full rounded-lg" />
	</div>
{:else if error}
	<Alert.Root variant="destructive" class="mt-6">
		<AlertTriangleIcon class="size-4" aria-hidden="true" />
		<Alert.Title>Cannot load admin console</Alert.Title>
		<Alert.Description>
			<p>{error}</p>
			{#if auth.user?.role === 'admin'}
				<Button variant="outline" size="sm" class="mt-3" onclick={load}>Retry</Button>
			{:else}
				<Button href="/" variant="outline" size="sm" class="mt-3">Back to Overview</Button>
			{/if}
		</Alert.Description>
	</Alert.Root>
{:else if stats}
	<section class="mt-6 grid gap-3 sm:grid-cols-3" aria-label="Platform totals">
		<div class="bg-card rounded-lg border p-4">
			<p class="text-muted-foreground text-xs">Users</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums">{stats.users.toLocaleString()}</p>
			<p class="text-muted-foreground mt-0.5 text-xs tabular-nums">{stats.active_users.toLocaleString()} active</p>
		</div>
		<div class="bg-card rounded-lg border p-4">
			<p class="text-muted-foreground text-xs">Stored objects</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums">{bytes(stats.stored_bytes)}</p>
			<p class="text-muted-foreground mt-0.5 text-xs tabular-nums">
				{stats.objects.toLocaleString()} objects across {stats.buckets.toLocaleString()} buckets
			</p>
		</div>
		<div class="bg-card rounded-lg border p-4">
			<p class="text-muted-foreground text-xs">Connected Drive pools</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums">{stats.accounts.toLocaleString()}</p>
			<p class="text-muted-foreground mt-0.5 text-xs tabular-nums">
				{bytes(stats.used_bytes)} used across accounts
			</p>
		</div>
	</section>

	<section class="mt-6 space-y-4" aria-labelledby="users-heading">
		<div class="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
			<h2 id="users-heading" class="text-base font-semibold">Users</h2>
			<div class="relative w-full sm:max-w-xs">
				<SearchIcon
					class="text-muted-foreground pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2"
					aria-hidden="true"
				/>
				<Label for="user-filter" class="sr-only">Filter users</Label>
				<Input id="user-filter" bind:value={query} placeholder="Filter by email or name..." class="pl-9" />
			</div>
		</div>

		<form class="bg-card space-y-3 rounded-lg border p-4" onsubmit={createUser}>
			<h3 class="text-sm font-semibold">Add user</h3>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<Label for="new-email">Email</Label>
					<Input id="new-email" type="email" required placeholder="tenant@example.com" bind:value={newEmail} />
				</div>
				<div class="space-y-1.5">
					<Label for="new-name">Name (optional)</Label>
					<Input id="new-name" type="text" bind:value={newName} />
				</div>
				<div class="space-y-1.5">
					<Label for="new-role">Role</Label>
					<select
						id="new-role"
						bind:value={newRole}
						class="border-input bg-background focus-visible:ring-ring h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:outline-none"
					>
						<option value="user">user</option>
						<option value="admin">admin</option>
					</select>
				</div>
				<div class="space-y-1.5">
					<Label for="new-password">Password (optional)</Label>
					<Input
						id="new-password"
						type="password"
						placeholder="Leave blank for Google sign-in only"
						bind:value={newPassword}
					/>
				</div>
			</div>
			<p class="text-muted-foreground text-xs">
				Users without a password can only sign in with Google. Accounts are invite-only; there is no public
				registration.
			</p>
			<Button type="submit" size="sm" disabled={creating}>{creating ? 'Adding…' : 'Add user'}</Button>
		</form>

		{#if filtered.length === 0}
			<div class="bg-card rounded-lg border border-dashed p-8 text-center">
				<p class="font-medium">No users match "{query}"</p>
				<Button variant="outline" size="sm" class="mt-3" onclick={() => (query = '')}>Clear filter</Button>
			</div>
		{:else}
			<div class="bg-card hidden overflow-x-auto rounded-lg border md:block">
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>User</Table.Head>
							<Table.Head>Role</Table.Head>
							<Table.Head>Status</Table.Head>
							<Table.Head class="text-right">Buckets</Table.Head>
							<Table.Head class="text-right">Drive pools</Table.Head>
							<Table.Head class="text-right">Stored</Table.Head>
							<Table.Head>Joined</Table.Head>
							<Table.Head class="text-right">Actions</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each filtered as u (u.id)}
							<Table.Row>
								<Table.Cell>
									<p class="font-medium">{u.name}</p>
									<p class="text-muted-foreground font-mono text-xs">{u.email}</p>
								</Table.Cell>
								<Table.Cell>
									<Badge variant="outline" class={u.role === 'admin' ? 'border-brand/40 text-brand' : undefined}>
										{u.role}
									</Badge>
								</Table.Cell>
								<Table.Cell>
									{#if u.disabled}
										<Badge variant="destructive">disabled</Badge>
									{:else}
										<Badge variant="secondary">active</Badge>
									{/if}
								</Table.Cell>
								<Table.Cell class="text-right tabular-nums">{u.buckets}</Table.Cell>
								<Table.Cell class="text-right tabular-nums">{u.accounts}</Table.Cell>
								<Table.Cell class="text-right tabular-nums">{bytes(u.stored_bytes)}</Table.Cell>
								<Table.Cell class="text-muted-foreground whitespace-nowrap">{date(u.created_at)}</Table.Cell>
								<Table.Cell class="text-right">
									{#if u.id !== 'admin' && u.id !== auth.user?.id}
										<Button
											variant={u.disabled ? 'outline' : 'destructive-ghost'}
											size="sm"
											onclick={() => (u.disabled ? toggleDisabled(u) : (pendingToggle = u))}
										>
											{u.disabled ? 'Enable' : 'Disable'}
										</Button>
										<Button variant="destructive-ghost" size="sm" onclick={() => (pendingRemove = u)}>
											Remove
										</Button>
									{:else}
										<span class="text-muted-foreground text-xs">Protected</span>
									{/if}
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			</div>

			<ul class="space-y-2.5 md:hidden">
				{#each filtered as u (u.id)}
					<li class="bg-card space-y-3 rounded-lg border p-4">
						<div class="flex items-start justify-between gap-2">
							<div class="min-w-0">
								<p class="truncate font-medium">{u.name}</p>
								<p class="text-muted-foreground truncate font-mono text-xs">{u.email}</p>
							</div>
							<div class="flex shrink-0 items-center gap-1.5">
								<Badge variant="outline" class={u.role === 'admin' ? 'border-brand/40 text-brand' : undefined}>
									{u.role}
								</Badge>
								{#if u.disabled}
									<Badge variant="destructive">disabled</Badge>
								{/if}
							</div>
						</div>
						<dl class="grid grid-cols-3 gap-2 border-t pt-2.5 text-xs">
							<div>
								<dt class="text-muted-foreground">Buckets</dt>
								<dd class="mt-0.5 font-medium tabular-nums">{u.buckets}</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">Drive pools</dt>
								<dd class="mt-0.5 font-medium tabular-nums">{u.accounts}</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">Stored</dt>
								<dd class="mt-0.5 font-medium tabular-nums">{bytes(u.stored_bytes)}</dd>
							</div>
						</dl>
						{#if u.id !== 'admin' && u.id !== auth.user?.id}
							<div class="flex justify-end gap-2 border-t pt-2.5">
								<Button
									variant={u.disabled ? 'outline' : 'destructive-ghost'}
									size="sm"
									onclick={() => (u.disabled ? toggleDisabled(u) : (pendingToggle = u))}
								>
									{u.disabled ? 'Enable user' : 'Disable user'}
								</Button>
								<Button variant="destructive-ghost" size="sm" onclick={() => (pendingRemove = u)}>
									Remove user
								</Button>
							</div>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</section>

	<section class="mt-6 space-y-4" aria-labelledby="limits-heading">
		<h2 id="limits-heading" class="text-base font-semibold">Tenant limits</h2>
		<form class="bg-card space-y-3 rounded-lg border p-4" onsubmit={saveLimits}>
			<div class="grid gap-3 sm:grid-cols-3">
				<div class="space-y-1.5">
					<Label for="lim-accounts">Drive accounts per user</Label>
					<Input id="lim-accounts" type="number" min="1" placeholder="No limit" bind:value={limAccounts} />
				</div>
				<div class="space-y-1.5">
					<Label for="lim-buckets">Buckets per user</Label>
					<Input id="lim-buckets" type="number" min="1" placeholder="No limit" bind:value={limBuckets} />
				</div>
				<div class="space-y-1.5">
					<Label for="lim-keys">S3 keys per user</Label>
					<Input id="lim-keys" type="number" min="1" placeholder="No limit" bind:value={limKeys} />
				</div>
			</div>
			<div class="grid gap-3 sm:grid-cols-3">
				<div class="space-y-1.5">
					<Label for="lim-bandwidth">Monthly transfer limit per user (GB)</Label>
					<Input id="lim-bandwidth" type="number" min="1" placeholder="No limit" bind:value={limBandwidthGb} />
				</div>
			</div>
			<p class="text-muted-foreground text-xs">Limits apply to non-admin users only. Leave a field blank for no limit.</p>
			<Button type="submit" size="sm">Save limits</Button>
		</form>
	</section>
{/if}

<AlertDialog.Root open={pendingToggle !== null} onOpenChange={(o) => !o && (pendingToggle = null)}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Disable {pendingToggle?.email}?</AlertDialog.Title>
			<AlertDialog.Description>
				This user will be blocked from signing in to the console and all S3 API requests using their access keys will be
				rejected until re-enabled.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={updating}>Cancel</AlertDialog.Cancel>
			<AlertDialog.Action
				variant="destructive"
				disabled={updating}
				onclick={() => pendingToggle && toggleDisabled(pendingToggle)}
			>
				{updating ? 'Disabling…' : 'Disable user'}
			</AlertDialog.Action>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>

<AlertDialog.Root open={pendingRemove !== null} onOpenChange={(o) => !o && (pendingRemove = null)}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Remove {pendingRemove?.email}?</AlertDialog.Title>
			<AlertDialog.Description>
				This permanently deletes the user account, their S3 access keys, empty buckets, and Drive
				account links. It never deletes files: if the user still owns stored objects, removal is
				refused — disable them and delete their buckets/objects first. To only block access, use
				Disable instead.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={removing}>Cancel</AlertDialog.Cancel>
			<AlertDialog.Action
				variant="destructive"
				disabled={removing}
				onclick={() => pendingRemove && removeUser(pendingRemove)}
			>
				{removing ? 'Removing…' : 'Remove user'}
			</AlertDialog.Action>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
