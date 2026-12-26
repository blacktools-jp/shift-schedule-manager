(() => {
  document.querySelectorAll('[data-admin-logout]').forEach((button) => {
    button.addEventListener('click', async () => {
      button.disabled = true;
      button.textContent = 'ログアウト中…';
      const cookie = document.cookie.split(';').map((item) => item.trim()).find((item) => item.startsWith('pallog_csrf='));
      const csrf = cookie ? decodeURIComponent(cookie.slice('pallog_csrf='.length)) : '';
      try {
        if (!csrf) throw new Error('missing csrf token');
        const response = await fetch('/api/auth/logout', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'x-csrf-token': csrf },
        });
        if (!response.ok) throw new Error('logout failed');
        window.location.assign('/login');
      } catch (_) {
        button.disabled = false;
        button.textContent = 'ログアウト';
        window.alert('ログアウトできませんでした。ページを再読み込みして、もう一度お試しください。');
      }
    });
  });
})();
