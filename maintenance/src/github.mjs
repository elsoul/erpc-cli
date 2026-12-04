// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * A small GitHub REST client: only what the maintenance tasks need.
 *
 * The token is the job's own GITHUB_TOKEN, scoped by the workflow's
 * `permissions:` block. Nothing here can do more than that block allows.
 */

const API_VERSION = "2022-11-28";

export class GitHub {
  /**
   * @param {{ token: string, repository: string, apiUrl?: string, fetchImpl?: typeof fetch }} opts
   */
  constructor({ token, repository, apiUrl, fetchImpl }) {
    if (!token) throw new Error("GITHUB_TOKEN is not set");
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository ?? "")) {
      throw new Error(`repository must be owner/name, got ${JSON.stringify(repository)}`);
    }
    this.token = token;
    this.repository = repository;
    this.apiUrl = (apiUrl ?? process.env.GITHUB_API_URL ?? "https://api.github.com").replace(/\/+$/, "");
    this.fetch = fetchImpl ?? fetch;
  }

  /** @param {string} path a path below the API root, starting with `/` */
  async request(method, path, { body, accept, raw } = {}) {
    const response = await this.fetch(`${this.apiUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${this.token}`,
        accept: accept ?? "application/vnd.github+json",
        "x-github-api-version": API_VERSION,
        ...(body ? { "content-type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      redirect: "follow",
    });
    if (!response.ok) {
      // The status and path only: a response body can echo request data.
      throw new Error(`GitHub ${method} ${path} answered ${response.status}`);
    }
    if (raw) return response.text();
    if (response.status === 204) return null;
    return response.json();
  }

  repo(path) {
    return `/repos/${this.repository}${path}`;
  }

  get(path, opts) {
    return this.request("GET", path, opts);
  }

  /** Every page of a list endpoint, up to `max` items. */
  async list(path, { max = 300, key } = {}) {
    const items = [];
    const sep = path.includes("?") ? "&" : "?";
    for (let page = 1; items.length < max; page += 1) {
      const data = await this.get(`${path}${sep}per_page=100&page=${page}`);
      const batch = key ? data[key] : data;
      if (!Array.isArray(batch)) throw new Error(`GitHub ${path} did not answer a list`);
      items.push(...batch);
      if (batch.length < 100) break;
    }
    return items.slice(0, max);
  }
}
