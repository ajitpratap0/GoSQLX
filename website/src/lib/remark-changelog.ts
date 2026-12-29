/**
 * Remark plugins for rendering CHANGELOG.md release sections on /changelog/<slug>/.
 *
 * Kept free of Node-only and path-alias imports so `node --test` can load this
 * file directly (see scripts/changelog.test.mjs).
 */
import type { Blockquote, Definition, Emphasis, Heading, Image, Link, Parent, PhrasingContent, Root, Text } from 'mdast';
import GithubSlugger from 'github-slugger';
import { SKIP, visit } from 'unist-util-visit';

export const GITHUB_REPO_URL = 'https://github.com/ajitpratap0/GoSQLX';
const GITHUB_RAW_URL = GITHUB_REPO_URL.replace('https://github.com/', 'https://raw.githubusercontent.com/');

/**
 * The page renders the release title as its only <h1>, and release sections in
 * CHANGELOG.md start at `###`. Re-level headings so the body starts at <h2> and
 * never skips a level (H1 -> H3 or H2 -> H4), keeping the outline accessible.
 */
export function remarkChangelogHeadings() {
  return (tree: Root) => {
    let min = 6;
    visit(tree, 'heading', (node: Heading) => {
      min = Math.min(min, node.depth);
    });
    const shift = min - 2;
    let previous = 1;
    visit(tree, 'heading', (node: Heading) => {
      const depth = Math.min(node.depth - shift, previous + 1, 6);
      node.depth = Math.max(depth, 2) as Heading['depth'];
      previous = node.depth;
    });
  };
}

export interface CollectedHeading {
  id: string;
  text: string;
  level: number;
}

/**
 * Adds the page's h2 and h3 headings to `out`, for its table of contents. Runs
 * after remarkChangelogHeadings, so levels are the rendered ones. Ids match the
 * ones rehype-slug gives the same headings.
 */
export function remarkCollectHeadings(out: CollectedHeading[]) {
  return (tree: Root) => {
    const slugger = new GithubSlugger();
    visit(tree, 'heading', (node: Heading) => {
      let text = '';
      visit(node, (child) => {
        if (child.type === 'text' || child.type === 'inlineCode') text += child.value;
      });
      const id = slugger.slug(text);
      if (id && node.depth <= 3) out.push({ id, text: text.trim(), level: node.depth });
    });
  };
}

/**
 * Gives every block of a release the classes of src/app/motion.css, so it
 * travels with the page scroll: list items one by one, other blocks whole. What
 * comes before the first heading is on screen when the page opens, so it only
 * leaves. Runs last, because it wraps nodes that other plugins look for.
 */
export function remarkScrollReveal() {
  return (tree: Root) => {
    let name = 'leaves';
    tree.children = tree.children.map((node) => {
      if (node.type === 'heading') {
        name = 'reveal';
        // Only the words move. The heading is a link target, and the browser would
        // scroll to where it is drawn instead of where it comes to rest.
        const words: Emphasis = {
          type: 'emphasis',
          children: node.children,
          data: { hName: 'span', hProperties: { className: [name, 'inline-block'] } },
        };
        return { ...node, children: [words] };
      }
      const data = { hProperties: { className: [name] } };
      if (node.type === 'paragraph') return { ...node, data };
      if (node.type === 'list') return { ...node, children: node.children.map((item) => ({ ...item, data })) };
      if (node.type === 'code' || node.type === 'table' || node.type === 'blockquote') {
        const box: Blockquote = { type: 'blockquote', children: [node], data: { hName: 'div', ...data } };
        return box;
      }
      return node;
    });
  };
}

/** `#123` preceded by start-of-text or a non-word character (not `&#123;`). */
const ISSUE_REF = /(^|[^\w&/#])#(\d{1,6})\b/g;

function splitText(value: string): PhrasingContent[] | null {
  const parts: PhrasingContent[] = [];
  let last = 0;
  for (const match of value.matchAll(ISSUE_REF)) {
    const start = (match.index ?? 0) + match[1].length;
    if (start > last) parts.push({ type: 'text', value: value.slice(last, start) });
    const num = match[2];
    const link: Link = {
      type: 'link',
      // GitHub redirects /issues/N to /pull/N when N is a pull request.
      url: `${GITHUB_REPO_URL}/issues/${num}`,
      children: [{ type: 'text', value: `#${num}` }],
    };
    parts.push(link);
    last = start + num.length + 1;
  }
  if (parts.length === 0) return null;
  if (last < value.length) parts.push({ type: 'text', value: value.slice(last) });
  return parts;
}

/**
 * Turn bare `#N` issue / pull request references in prose into links to the
 * GitHub repository. Text already inside a link, and inline or fenced code,
 * is left untouched.
 */
export function remarkGithubIssueRefs() {
  return (tree: Root) => {
    visit(tree, (node, index, parent: Parent | undefined) => {
      if (node.type === 'link' || node.type === 'linkReference' || node.type === 'definition') {
        return SKIP;
      }
      if (node.type !== 'text' || !parent || index === undefined) return undefined;
      const replacement = splitText((node as Text).value);
      if (!replacement) return undefined;
      parent.children.splice(index, 1, ...(replacement as Parent['children']));
      return [SKIP, index + replacement.length];
    });
  };
}

export interface RepoLinkOptions {
  /**
   * Git ref the release section was cut from (e.g. `v1.18.0`). Repo files that the
   * site does not serve link to GitHub at this ref, so the link shows the file as
   * it was at that release. Falls back to `main` when omitted (Unreleased).
   */
  ref?: string;
  /**
   * Map a repo-root-relative path (e.g. `docs/MCP_GUIDE.md`) to the site route that
   * serves it (e.g. `/docs/mcp-guide/`), or null when the site does not serve it.
   * Injected so this module stays free of Node-only and path-alias imports.
   */
  resolveDocRoute?: (repoPath: string) => string | null;
}

/** Collapse `.` and `..` segments; null when the path escapes the repository root. */
function normalizeRepoPath(raw: string): string | null {
  const out: string[] = [];
  for (const seg of raw.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (out.pop() === undefined) return null;
    } else out.push(seg);
  }
  return out.join('/');
}

/**
 * Rewrite a repo-relative URL written for GitHub (CHANGELOG.md is rendered on GitHub
 * AND on the site) into one that works on the site. Absolute URLs, root-relative site
 * links and in-page anchors are returned unchanged.
 */
export function rewriteRepoLink(url: string, options: RepoLinkOptions = {}, asImage = false): string {
  if (!url || /^([a-z][a-z0-9+.-]*:|\/|#)/i.test(url)) return url;
  const suffixAt = url.search(/[?#]/);
  const target = suffixAt === -1 ? url : url.slice(0, suffixAt);
  const suffix = suffixAt === -1 ? '' : url.slice(suffixAt);
  const hash = suffix.startsWith('#') ? suffix : '';
  const repoPath = normalizeRepoPath(target);
  if (!repoPath) return url;

  if (!asImage) {
    let decoded = repoPath;
    try {
      decoded = decodeURIComponent(repoPath);
    } catch {
      /* keep the raw path */
    }
    const route = options.resolveDocRoute?.(decoded);
    // The site's heading ids are lower-case github-slugger ids.
    if (route) return `${route}${hash.toLowerCase()}`;
  }
  // Note: a release page is published when its dated CHANGELOG section merges, which is
  // shortly before the tag is pushed, and v0.9.0/v1.5.1 were never tagged. Non-doc links
  // in such sections would 404 on GitHub until/unless the tag exists; prefer linking docs.
  const ref = options.ref || 'main';
  if (asImage) return `${GITHUB_RAW_URL}/${ref}/${repoPath}`;
  const slash = target.endsWith('/');
  const isDir = slash || !/\.[^/.]+$/.test(repoPath);
  return `${GITHUB_REPO_URL}/${isDir ? 'tree' : 'blob'}/${ref}/${repoPath}${slash ? '/' : ''}${suffix}`;
}

/**
 * Make repo-relative links, images and reference definitions in a CHANGELOG.md
 * release section work on /changelog/<slug>/ (they otherwise resolve against the
 * page URL and 404). Pair with scripts/check-docs-links.mjs, which fails CI when
 * such a link points at a path that does not exist in the repository.
 */
export function remarkChangelogRepoLinks(options: RepoLinkOptions = {}) {
  return (tree: Root) => {
    visit(tree, (node) => {
      if (node.type === 'link' || node.type === 'definition') {
        const n = node as Link | Definition;
        n.url = rewriteRepoLink(n.url, options);
      } else if (node.type === 'image') {
        const n = node as Image;
        n.url = rewriteRepoLink(n.url, options, true);
      }
    });
  };
}
