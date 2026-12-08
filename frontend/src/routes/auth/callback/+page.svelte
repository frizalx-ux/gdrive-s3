<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { setToken } from '#lib/api.js';
	import { auth } from '#lib/auth.svelte.js';

	let error = $state('');

	onMount(async () => {
		const hash = window.location.hash.startsWith('#') ? window.location.hash.slice(1) : window.location.hash;
		const params = new URLSearchParams(hash);
		const token = params.get('token');
		if (!token) {
			error = 'Missing authentication token.';
			return;
		}
		try {
			setToken(token);
			await auth.ensureLoaded();
			await goto('/');
		} catch (err) {
			error = (err as Error).message || 'Failed to complete sign-in.';
		}
	});
</script>

<svelte:head>
	<title>Signing in… · gdrive-s3</title>
</svelte:head>

<div class="flex min-h-dvh flex-col items-center justify-center px-4 py-12">
	<main class="mx-auto w-full max-w-sm">
		<div class="bg-card rounded-lg border p-6 text-center sm:p-7">
			{#if error}
				<h1 class="text-lg font-semibold tracking-tight">Sign-in failed</h1>
				<p class="text-destructive mt-2 text-sm" role="alert">{error}</p>
				<a
					href="/login"
					class="text-muted-foreground hover:text-foreground mt-4 inline-block text-sm underline underline-offset-4"
				>
					Back to sign in
				</a>
			{:else}
				<h1 class="text-lg font-semibold tracking-tight">Signing you in…</h1>
				<p class="text-muted-foreground mt-2 text-sm">Completing Google authentication.</p>
			{/if}
		</div>
	</main>
</div>
