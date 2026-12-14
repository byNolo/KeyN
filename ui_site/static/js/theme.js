// KeyN V2 Theme Management System

class ThemeManager {
  constructor() {
    this.init();
  }

  init() {
    const urlParams = new URLSearchParams(window.location.search);
    const urlTheme = urlParams.get('theme');

    if (urlTheme === 'light' || urlTheme === 'dark') {
      this.setTheme(urlTheme);
      localStorage.setItem('keyn-theme', urlTheme);
    } else {
      const savedTheme = localStorage.getItem('keyn-theme');
      if (savedTheme === 'light' || savedTheme === 'dark') {
        this.setTheme(savedTheme);
      } else {
        const systemPrefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
        this.setTheme(systemPrefersDark ? 'dark' : 'light');
      }
    }

    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', (e) => {
      if (!localStorage.getItem('keyn-theme')) {
        this.setTheme(e.matches ? 'dark' : 'light');
      }
    });

    this.bindThemeToggles();
  }

  setTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    this.currentTheme = theme;

    const toggles = document.querySelectorAll('.theme-toggle');
    toggles.forEach((btn) => {
      btn.setAttribute('aria-label', `Switch to ${theme === 'light' ? 'dark' : 'light'} mode`);
      btn.setAttribute('title', `Switch to ${theme === 'light' ? 'dark' : 'light'} mode`);
    });
  }

  toggleTheme() {
    const newTheme = this.currentTheme === 'light' ? 'dark' : 'light';
    this.setTheme(newTheme);
    localStorage.setItem('keyn-theme', newTheme);
  }

  bindThemeToggles() {
    let toggles = document.querySelectorAll('.theme-toggle');

    if (toggles.length === 0) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'theme-toggle theme-toggle-floating';
      btn.setAttribute('aria-label', 'Toggle theme');
      btn.innerHTML = this.getToggleMarkup();
      document.body.appendChild(btn);
      toggles = document.querySelectorAll('.theme-toggle');
    }

    toggles.forEach((btn) => {
      if (!btn.querySelector('.sun-icon')) {
        btn.innerHTML = this.getToggleMarkup();
      }
      if (btn.dataset.themeBound === 'true') return;
      btn.dataset.themeBound = 'true';
      btn.addEventListener('click', () => this.toggleTheme());
    });

    this.setTheme(this.currentTheme);
  }

  getToggleMarkup() {
    return `
      <span class="sun-icon" aria-hidden="true">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>
      </span>
      <span class="moon-icon" aria-hidden="true">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>
      </span>
    `;
  }

  getCurrentTheme() {
    return this.currentTheme;
  }

  forceTheme(theme) {
    if (theme === 'light' || theme === 'dark') {
      this.setTheme(theme);
      localStorage.setItem('keyn-theme', theme);
    }
  }
}

function getThemeFromUrl() {
  const urlParams = new URLSearchParams(window.location.search);
  return urlParams.get('theme');
}

function setThemeInUrl(theme) {
  const url = new URL(window.location);
  if (theme === 'light' || theme === 'dark') {
    url.searchParams.set('theme', theme);
  } else {
    url.searchParams.delete('theme');
  }
  window.history.replaceState({}, '', url);
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { ThemeManager, getThemeFromUrl, setThemeInUrl };
}
