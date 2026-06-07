/**
 * Tiny World Builder — PocketBase Auth Adapter
 * Replaces Netlify Identity with a PocketBase-compatible API surface.
 */

(function () {
  'use strict';

  const PB_URL = 'https://auth.home.martini.wang:50443';
  let pb = null;

  // Lazy-init PocketBase so the script can be loaded before DOMContentLoaded.
  function getPB() {
    if (!pb) {
      if (typeof PocketBase === 'undefined') {
        throw new MissingIdentityError('PocketBase SDK not loaded');
      }
      pb = new PocketBase(PB_URL);
    }
    return pb;
  }

  /* ------------------------------------------------------------------
     Error classes (mirrors Netlify Identity errors used by the app)
     ------------------------------------------------------------------ */
  class AuthError extends Error {
    constructor(message, status = 400) {
      super(message);
      this.name = 'AuthError';
      this.status = status;
    }
  }

  class MissingIdentityError extends Error {
    constructor(message) {
      super(message);
      this.name = 'MissingIdentityError';
    }
  }

  /* ------------------------------------------------------------------
     Helpers
     ------------------------------------------------------------------ */
  function wrapError(err) {
    if (err instanceof AuthError || err instanceof MissingIdentityError) return err;
    const msg = err?.message || String(err);
    const status = err?.status || err?.response?.status || 400;
    return new AuthError(msg, status);
  }

  function normalizeUser(pbUser) {
    if (!pbUser) return null;
    return {
      id: pbUser.id,
      email: pbUser.email,
      username: pbUser.username || pbUser.email?.split('@')[0] || '',
      display_name: pbUser.name || pbUser.username || '',
      full_name: pbUser.name || '',
      avatar_url: pbUser.avatar || '',
      emailVerified: pbUser.verified || false,
      // Netlify-shaped token bag (app reads user.token.access_token)
      token: {
        access_token: pb.authStore.token,
        token_type: 'Bearer',
      },
      // Expose raw PocketBase model for new code
      _raw: pbUser,
    };
  }

  /* ------------------------------------------------------------------
     Public API
     ------------------------------------------------------------------ */
  const Auth = {
    AuthError,
    MissingIdentityError,

    async login(email, password) {
      const p = getPB();
      const authData = await p.collection('users').authWithPassword(email, password);
      return normalizeUser(authData.record);
    },

    async signup(email, password, meta = {}) {
      const p = getPB();
      const body = {
        email,
        password,
        passwordConfirm: password,
        username: meta.username || email.split('@')[0],
        name: meta.display_name || meta.full_name || meta.name || '',
        ...meta,
      };
      const record = await p.collection('users').create(body);
      // Auto-login after signup (PocketBase requires separate auth call)
      try {
        await p.collection('users').authWithPassword(email, password);
      } catch (_) {
        // If auto-login fails, still return the record; caller checks emailVerified.
      }
      return normalizeUser(record);
    },

    async logout() {
      const p = getPB();
      p.authStore.clear();
    },

    async getUser() {
      const p = getPB();
      if (!p.authStore.isValid) return null;
      // Refresh auth to ensure token validity
      try {
        await p.collection('users').authRefresh();
      } catch (_) {
        p.authStore.clear();
        return null;
      }
      return normalizeUser(p.authStore.model);
    },

    async getSettings() {
      // The app only checks settings.providers.google to show/hide OAuth buttons.
      // PocketBase OAuth is configured server-side; we return an empty object
      // so the buttons stay hidden unless you explicitly enable Google OAuth.
      return { providers: {} };
    },

    async oauthLogin(provider) {
      const p = getPB();
      // PocketBase OAuth2 redirect
      const redirectUrl = new URL('/auth.html', location.origin).href;
      await p.collection('users').authWithOAuth2({
        provider,
        redirectUrl,
      });
    },

    async handleAuthCallback() {
      const p = getPB();
      const hash = location.hash;
      const params = new URLSearchParams(location.search);

      // PocketBase OAuth2 success callback contains ?code=...&state=...
      if (params.has('code') && params.has('state')) {
        try {
          await p.collection('users').authWithOAuth2Code(
            params.get('provider') || 'google',
            params.get('code'),
            params.get('state'),
            new URL('/auth.html', location.origin).href,
          );
          return { type: 'oauth' };
        } catch (err) {
          throw wrapError(err);
        }
      }

      // Email confirmation / password reset tokens in hash
      if (hash.includes('confirmation_token')) {
        const token = new URLSearchParams(hash.slice(1)).get('confirmation_token');
        if (token) {
          await p.collection('users').confirmVerification(token);
          return { type: 'confirmation' };
        }
      }
      if (hash.includes('recovery_token')) {
        const token = new URLSearchParams(hash.slice(1)).get('recovery_token');
        if (token) {
          await p.collection('users').confirmPasswordReset(token, '', '');
          return { type: 'recovery' };
        }
      }
      if (hash.includes('invite_token')) {
        return { type: 'invite' };
      }
      if (hash.includes('email_change_token')) {
        return { type: 'email_change' };
      }

      return null;
    },

    async requestPasswordRecovery(email) {
      const p = getPB();
      await p.collection('users').requestPasswordReset(email);
    },

    async updateUser(data) {
      const p = getPB();
      const user = p.authStore.model;
      if (!user) throw new AuthError('Not authenticated', 401);
      const record = await p.collection('users').update(user.id, data);
      return normalizeUser(record);
    },
  };

  // Expose as window.NetlifyAuth so the existing initAuth() code works unchanged.
  window.NetlifyAuth = Auth;
  window.Auth = Auth;
})();
