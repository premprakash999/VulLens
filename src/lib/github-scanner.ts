import { resilientFetch } from '@/src/lib/http-resilience';

export interface ParsedGitHubRepoTarget {
  readonly owner: string;
  readonly repo: string;
  readonly branch?: string;
}

export interface GitHubRepoScanResult {
  readonly owner: string;
  readonly repo: string;
  readonly branch: string;
  readonly repoFullName: string;
  readonly files: Array<{ filename: string; content: string }>;
  readonly discoveredTotal: number;
  readonly skippedCount: number;
  readonly failedCount: number;
  readonly treeTruncated: boolean;
  readonly fromCache?: boolean;
  readonly isPrivate?: boolean;
  readonly authenticated?: boolean;
}

export interface GitHubScanOptions {
  readonly forceRefresh?: boolean;
  readonly token?: string;
}

const VALID_SEGMENT = /^[A-Za-z0-9_.-]+$/;
const VALID_BRANCH = /^[A-Za-z0-9_./-]+$/;
const VALID_PAT_CHARS = /^[\x21-\x7E]+$/;
const MAX_PAT_LENGTH = 256;
const MAX_FETCH_MANIFESTS = 40;
const MAX_RAW_MANIFEST_BYTES = 2 * 1024 * 1024; // 2 MB per remote manifest
const REPO_CACHE_TTL_MS = 5 * 60_000;
const MAX_REPO_CACHE_ENTRIES = 25;
const REPO_SCAN_CACHE = new Map<string, { expiresAt: number; result: GitHubRepoScanResult }>();

export function clearGitHubScanCache(): void {
  REPO_SCAN_CACHE.clear();
}

/**
 * Validates and trims an optional GitHub Personal Access Token (classic or fine-grained).
 * Rejects control characters, newlines, or whitespace to prevent HTTP header injection.
 */
export function sanitizeGitHubToken(rawToken?: string): string | undefined {
  if (typeof rawToken !== 'string') return undefined;
  const trimmed = rawToken.trim();
  if (!trimmed) return undefined;
  if (trimmed.length > MAX_PAT_LENGTH || !VALID_PAT_CHARS.test(trimmed)) {
    throw new Error(
      'Invalid GitHub Personal Access Token format. Remove whitespace or line breaks and try again.'
    );
  }
  return trimmed;
}

function buildGitHubHeaders(token?: string, accept = 'application/vnd.github+json'): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: accept,
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function formatRateLimitReset(res: Response): string {
  const raw = res.headers?.get('x-ratelimit-reset');
  if (!raw) return '';
  const resetEpochSec = Number.parseInt(raw, 10);
  if (!Number.isFinite(resetEpochSec) || resetEpochSec <= 0) return '';
  const waitMin = Math.max(1, Math.ceil((resetEpochSec * 1000 - Date.now()) / 60_000));
  return ` Resets in ~${waitMin} min.`;
}

const IGNORED_PATH_SEGMENTS = new Set([
  'node_modules',
  'vendor',
  'dist',
  'build',
  'target',
  '.git',
  '__fixtures__',
  'fixtures',
  'testdata',
  'test-fixtures',
]);

const EXACT_MANIFEST_NAMES = new Set([
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'directory.packages.props',
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'requirements.txt',
  'pyproject.toml',
  'poetry.lock',
  'uv.lock',
  'go.mod',
  'cargo.toml',
  'cargo.lock',
  'composer.lock',
  'gemfile.lock',
  'dockerfile',
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'compose.yaml',
  '.terraform.lock.hcl',
  'versions.tf',
  'providers.tf',
  'main.tf',
  'mcp.json',
  '.mcp.json',
  'mcp-config.json',
  'mcp_config.json',
  'claude_desktop_config.json',
  'claude.md',
  'agents.md',
  'gemini.md',
  '.cursorrules',
  '.windsurfrules',
  'copilot-instructions.md',
  'modelfile',
]);

export function isSupportedManifestPath(relPath: string): boolean {
  if (!relPath || relPath.includes('..') || relPath.startsWith('/')) return false;
  const segments = relPath.split('/');
  if (segments.some((s) => IGNORED_PATH_SEGMENTS.has(s.toLowerCase()))) return false;
  const lowerPath = relPath.toLowerCase();
  if (
    lowerPath.startsWith('.github/workflows/') &&
    (lowerPath.endsWith('.yml') || lowerPath.endsWith('.yaml'))
  ) {
    return true;
  }
  if (lowerPath.includes('.cursor/rules/') && lowerPath.endsWith('.mdc')) {
    return true;
  }
  const base = segments[segments.length - 1].toLowerCase();
  if (EXACT_MANIFEST_NAMES.has(base)) return true;
  if (base.endsWith('.csproj')) return true;
  if (base.startsWith('dockerfile.')) return true;
  if (base.startsWith('requirements') && base.endsWith('.txt')) return true;
  return false;
}

function manifestPriority(relPath: string): number {
  const depth = relPath.split('/').length;
  const base = relPath.split('/').pop()?.toLowerCase() || '';
  const isLock =
    base === 'package-lock.json' ||
    base === 'pnpm-lock.yaml' ||
    base === 'yarn.lock' ||
    base === 'bun.lock' ||
    base === 'cargo.lock' ||
    base === 'poetry.lock' ||
    base === 'uv.lock' ||
    base === 'composer.lock' ||
    base === 'gemfile.lock';
  // Prefer shallower manifests first; primary manifests slightly ahead of deep lockfiles
  return depth * 10 + (isLock ? 2 : 0);
}

/**
 * Parses and strictly validates a GitHub repository reference (public or private with PAT).
 * Accepts: "owner/repo", "github.com/owner/repo", "https://github.com/owner/repo(/tree/branch)".
 */
export function parseGitHubRepoInput(rawInput: string): ParsedGitHubRepoTarget {
  const trimmed = rawInput.trim().replace(/\/+$/, '');
  if (!trimmed || trimmed.length > 300) {
    throw new Error('Enter a GitHub repository like owner/repo or https://github.com/owner/repo.');
  }
  if (trimmed.includes('..') || trimmed.toLowerCase().includes('%2e')) {
    throw new Error('Repository URL contains unsupported path traversal segments.');
  }

  let owner = '';
  let repo = '';
  let branch: string | undefined;

  if (/^https?:\/\//i.test(trimmed) || trimmed.toLowerCase().startsWith('github.com/')) {
    const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    let url: URL;
    try {
      url = new URL(withProto);
    } catch {
      throw new Error('Invalid GitHub repository URL.');
    }
    const host = url.hostname.toLowerCase();
    if (host !== 'github.com' && host !== 'www.github.com') {
      throw new Error('Only github.com repositories are supported for instant scan.');
    }
    const parts = url.pathname.split('/').filter(Boolean);
    if (parts.length < 2) {
      throw new Error('Include both owner and repository name (e.g. github.com/owner/repo).');
    }
    owner = parts[0];
    repo = parts[1].replace(/\.git$/i, '');
    if (parts[2] === 'tree' && parts.length >= 4) {
      branch = parts.slice(3).join('/');
    }
  } else {
    const parts = trimmed.split('/').filter(Boolean);
    if (parts.length !== 2) {
      throw new Error('Use owner/repo or a full https://github.com/owner/repo URL.');
    }
    owner = parts[0];
    repo = parts[1].replace(/\.git$/i, '');
  }

  if (
    !VALID_SEGMENT.test(owner) ||
    !VALID_SEGMENT.test(repo) ||
    owner === '.' ||
    owner === '..' ||
    repo === '.' ||
    repo === '..'
  ) {
    throw new Error('Repository owner or name contains unsupported characters.');
  }

  if (branch && (!VALID_BRANCH.test(branch) || branch.includes('..'))) {
    throw new Error('Branch name contains unsupported characters.');
  }

  return { owner, repo, branch };
}

interface GitHubTreeEntry {
  path?: string;
  type?: string;
  size?: number;
}

export async function scanPublicGitHubRepo(
  rawInput: string,
  onProgress?: (message: string) => void,
  signal?: AbortSignal,
  options?: GitHubScanOptions
): Promise<GitHubRepoScanResult> {
  const target = parseGitHubRepoInput(rawInput);
  const safeToken = sanitizeGitHubToken(options?.token);
  const authenticated = Boolean(safeToken);
  const repoFullName = `${target.owner}/${target.repo}`;
  const cacheKey = `${repoFullName.toLowerCase()}@${(target.branch || '').toLowerCase()}`;

  // Never serve or retain private/authenticated scans in shared module-level cache
  if (!authenticated && !options?.forceRefresh) {
    const cached = REPO_SCAN_CACHE.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return { ...cached.result, fromCache: true };
    }
    if (cached) REPO_SCAN_CACHE.delete(cacheKey);
  }

  onProgress?.(
    authenticated
      ? `Inspecting repository ${repoFullName} (PAT authenticated)...`
      : `Inspecting public repository ${repoFullName}...`
  );

  let branch = target.branch;
  let isPrivate = false;
  if (!branch || authenticated) {
    const repoRes = await resilientFetch(
      `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}`,
      {
        method: 'GET',
        headers: buildGitHubHeaders(safeToken),
        signal,
      }
    );

    if (repoRes.status === 401) {
      throw new Error(
        'GitHub rejected the Personal Access Token (HTTP 401). Verify the token has read-only Contents permission and has not expired.'
      );
    }
    if (repoRes.status === 404) {
      throw new Error(
        authenticated
          ? `Repository "${repoFullName}" was not found or the PAT lacks Contents (read-only) access to it.`
          : `Repository "${repoFullName}" was not found or is private. Provide an optional session PAT (Contents: Read-only) or upload local manifests instead.`
      );
    }
    if (repoRes.status === 403 || repoRes.status === 429) {
      throw new Error(
        authenticated
          ? `GitHub API rate limit or permission check failed (HTTP ${repoRes.status}).${formatRateLimitReset(repoRes)} Verify PAT scope or retry later.`
          : `GitHub public API rate limit reached (60 requests/hour per IP).${formatRateLimitReset(repoRes)} Add an optional read-only PAT (5,000 req/hr) or upload local manifests.`
      );
    }
    if (!repoRes.ok) {
      throw new Error(`GitHub API returned HTTP ${repoRes.status} for ${repoFullName}.`);
    }

    const repoData = (await repoRes.json()) as { default_branch?: string; private?: boolean };
    isPrivate = Boolean(repoData.private);
    if (isPrivate && !authenticated) {
      throw new Error(
        'Private repositories require a GitHub Personal Access Token (read-only Contents scope) or local manifest upload.'
      );
    }
    if (!branch) {
      const candidateBranch =
        typeof repoData.default_branch === 'string' ? repoData.default_branch.trim() : 'main';
      if (
        !candidateBranch ||
        !VALID_BRANCH.test(candidateBranch) ||
        candidateBranch.includes('..') ||
        candidateBranch.toLowerCase().includes('%2e')
      ) {
        throw new Error(`Repository "${repoFullName}" returned an unsupported default branch name.`);
      }
      branch = candidateBranch;
    }
  }

  onProgress?.(`Discovering manifests in ${repoFullName}@${branch}...`);

  const encodedBranch = branch
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  const treeRes = await resilientFetch(
    `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/git/trees/${encodedBranch}?recursive=1`,
    {
      method: 'GET',
      headers: buildGitHubHeaders(safeToken),
      signal,
    }
  );

  if (treeRes.status === 401) {
    throw new Error(
      'GitHub rejected the Personal Access Token (HTTP 401) while reading repository tree.'
    );
  }
  if (treeRes.status === 404) {
    throw new Error(`Branch "${branch}" not found in ${repoFullName}.`);
  }
  if (treeRes.status === 403 || treeRes.status === 429) {
    throw new Error(
      authenticated
        ? `GitHub API rate limit or permission check failed (HTTP ${treeRes.status}).${formatRateLimitReset(treeRes)}`
        : `GitHub public API rate limit reached.${formatRateLimitReset(treeRes)} Add a read-only PAT or upload local manifests.`
    );
  }
  if (!treeRes.ok) {
    throw new Error(`Unable to read file tree for ${repoFullName}@${branch} (HTTP ${treeRes.status}).`);
  }

  const treePayload = (await treeRes.json()) as {
    tree?: GitHubTreeEntry[];
    truncated?: boolean;
  };
  const treeTruncated = Boolean(treePayload.truncated);
  const allCandidates = (treePayload.tree || [])
    .filter(
      (entry): entry is Required<Pick<GitHubTreeEntry, 'path'>> & GitHubTreeEntry =>
        entry.type === 'blob' &&
        typeof entry.path === 'string' &&
        isSupportedManifestPath(entry.path) &&
        (entry.size === undefined || entry.size <= MAX_RAW_MANIFEST_BYTES)
    )
    .sort((a, b) => manifestPriority(a.path) - manifestPriority(b.path));

  if (allCandidates.length === 0) {
    throw new Error(
      `No supported manifests (package.json, pom.xml, go.mod, Cargo.lock, requirements.txt, Dockerfile, etc.) found in ${repoFullName}@${branch}.`
    );
  }

  const selected = allCandidates.slice(0, MAX_FETCH_MANIFESTS);
  const skippedCount = Math.max(0, allCandidates.length - selected.length);

  onProgress?.(
    `Fetching ${selected.length} manifest${selected.length === 1 ? '' : 's'} from ${repoFullName}@${branch}...`
  );

  const fetchedFiles: Array<{ filename: string; content: string }> = [];
  let failedCount = 0;
  const CONCURRENCY = 6;

  for (let i = 0; i < selected.length; i += CONCURRENCY) {
    if (signal?.aborted) {
      throw new DOMException('GitHub scan aborted', 'AbortError');
    }
    const batch = selected.slice(i, i + CONCURRENCY);
    const settled = await Promise.allSettled(
      batch.map(async (entry) => {
        const encodedPath = entry.path
          .split('/')
          .map((seg) => encodeURIComponent(seg))
          .join('/');

        // Use CORS-safe GitHub Contents API when PAT-authenticated (works seamlessly on private repos);
        // keep fast public raw.githubusercontent.com fetch when unauthenticated.
        const res = authenticated
          ? await resilientFetch(
              `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/contents/${encodedPath}?ref=${encodeURIComponent(branch)}`,
              {
                method: 'GET',
                headers: buildGitHubHeaders(safeToken, 'application/vnd.github.raw+json'),
                signal,
              }
            )
          : await resilientFetch(
              `https://raw.githubusercontent.com/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/${encodedBranch}/${encodedPath}`,
              { method: 'GET', signal }
            );

        if (!res.ok) return null;
        const contentLenHeader = res.headers?.get('content-length');
        if (contentLenHeader) {
          const declaredBytes = Number.parseInt(contentLenHeader, 10);
          if (Number.isFinite(declaredBytes) && declaredBytes > MAX_RAW_MANIFEST_BYTES) {
            return null;
          }
        }
        const text = await res.text();
        if (text.length > MAX_RAW_MANIFEST_BYTES) return null;
        return {
          filename: `${repoFullName}/${entry.path}`,
          content: text,
        };
      })
    );

    for (const item of settled) {
      if (item.status === 'fulfilled' && item.value) {
        fetchedFiles.push(item.value);
      } else {
        failedCount++;
      }
    }
  }

  if (fetchedFiles.length === 0) {
    throw new Error(`Found manifests in ${repoFullName}, but none could be downloaded.`);
  }

  const result: GitHubRepoScanResult = {
    owner: target.owner,
    repo: target.repo,
    branch,
    repoFullName,
    files: fetchedFiles,
    discoveredTotal: allCandidates.length,
    skippedCount,
    failedCount,
    treeTruncated,
    fromCache: false,
    isPrivate,
    authenticated,
  };

  // Cache clean unauthenticated public scans briefly to protect the 60 req/hr quota.
  // Never cache authenticated or private repository manifests in memory.
  if (!authenticated && !isPrivate && failedCount === 0) {
    if (REPO_SCAN_CACHE.size >= MAX_REPO_CACHE_ENTRIES) {
      const oldestKey = REPO_SCAN_CACHE.keys().next().value;
      if (oldestKey) REPO_SCAN_CACHE.delete(oldestKey);
    }
    REPO_SCAN_CACHE.set(cacheKey, {
      expiresAt: Date.now() + REPO_CACHE_TTL_MS,
      result,
    });
  }

  return result;
}

export const scanGitHubRepo = scanPublicGitHubRepo;
