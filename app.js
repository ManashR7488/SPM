 // ===== Configuration & Utilities =====
    const SALT_KEY = 'pm_salt';          // localStorage key for PBKDF2 salt
    const VAULT_KEY = 'pm_vault';        // fallback internal use
    const DB_CONFIG_KEY = 'pm_db_config';// localStorage key for Database config
    const ITERATIONS = 200000;           // PBKDF2 iterations (tune for security vs. performance)
    const TEXT_ENCODER = new TextEncoder();
    const TEXT_DECODER = new TextDecoder();

    // Show toast notification
    function showToast(msg) {
      const toast = document.getElementById('toast');
      toast.textContent = msg;
      toast.classList.add('toast-show');
      toast.classList.remove('toast-hide');
      // hide after 3s
      setTimeout(() => {
        toast.classList.add('toast-hide');
        toast.classList.remove('toast-show');
      }, 3000);
    }

    // Convert ArrayBuffer to Base64
    function arrayBufferToBase64(buf) {
      const bytes = new Uint8Array(buf);
      let binary = '';
      for (let b of bytes) {
        binary += String.fromCharCode(b);
      }
      return window.btoa(binary);
    }
    // Convert Base64 to ArrayBuffer
    function base64ToArrayBuffer(b64) {
      const binary = window.atob(b64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes.buffer;
    }

    // Derive CryptoKey from password and salt (PBKDF2, SHA-256)
    async function deriveKey(password, salt) {
      const keyMaterial = await crypto.subtle.importKey(
        'raw',
        TEXT_ENCODER.encode(password),
        'PBKDF2',
        false,
        ['deriveKey']
      );
      return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    }

    // Encrypt plaintext (UTF-8) with AES-GCM, returns {iv, data} (Uint8Arrays)
    async function encryptData(plaintext, key) {
      const iv = crypto.getRandomValues(new Uint8Array(12));  // 96-bit IV
      const cipherBuf = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        key,
        TEXT_ENCODER.encode(plaintext)
      );
      return { iv, data: new Uint8Array(cipherBuf) };
    }

    // Decrypt cipher data with AES-GCM, returns decrypted string or null on failure
    async function decryptData(iv, dataBuf, key) {
      try {
        const plainBuf = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv },
          key,
          dataBuf
        );
        return TEXT_DECODER.decode(plainBuf);
      } catch (e) {
        // decryption failed (wrong key or tampering)
        return null;
      }
    }

    // ===== Supabase REST API Integration =====
    
    function getDBConfig() {
      const configStr = localStorage.getItem(DB_CONFIG_KEY);
      return configStr ? JSON.parse(configStr) : null;
    }

    // Generalized Supabase fetch abstraction
    async function dbFetch(method, queryParams = '', body = null, extraHeaders = {}) {
      const config = getDBConfig();
      if (!config) throw new Error('Database not configured');
      
      const url = `${config.url}/rest/v1/${config.collection}${queryParams}`;
      
      const options = {
        method,
        headers: {
          'Content-Type': 'application/json',
          'apikey': config.apiKey,
          'Authorization': `Bearer ${config.apiKey}`,
          ...extraHeaders
        }
      };

      if (body) {
        options.body = JSON.stringify(body);
      }

      const response = await fetch(url, options);
      if (!response.ok) {
        throw new Error(`DB Error: ${response.statusText}`);
      }
      
      // Parse JSON safely only if there is a response body
      const responseText = await response.text();
      return responseText ? JSON.parse(responseText) : null;
    }

    // ===== Vault Storage: Save & Load =====

    // Encrypt and save the vault object (JSON) to Supabase
    async function saveVault(masterPassword, vaultObj) {
      if (!getDBConfig()) {
        alert('Please configure Database Settings first.');
        return;
      }
      
      const saltB64 = localStorage.getItem(SALT_KEY);
      const salt = base64ToArrayBuffer(saltB64);
      const key = await deriveKey(masterPassword, salt);
      const vaultJson = JSON.stringify(vaultObj);
      const { iv, data } = await encryptData(vaultJson, key);
      
      const payload = {
        id: "master_vault", // Set explicitly for PK collision
        iv: arrayBufferToBase64(iv),
        data: arrayBufferToBase64(data),
        salt: saltB64 // Sync salt so other devices can log in
      };
      
      // UPSERT in Supabase using POST + Prefer resolution=merge-duplicates header
      await dbFetch('POST', '', payload, { 'Prefer': 'resolution=merge-duplicates' });
    }

    // Load and decrypt vault; returns object or null if no vault
    async function loadVault(masterPassword) {
      if (!getDBConfig()) return { entries: [] };
      
      // Query specific record where id=master_vault
      const data = await dbFetch('GET', '?id=eq.master_vault&select=*');
      if (!data || data.length === 0) return { entries: [] };
      
      const dbDoc = data[0];
      
      // If DB has a salt, sync it to local storage
      if (dbDoc.salt) {
        localStorage.setItem(SALT_KEY, dbDoc.salt);
      }
      
      const saltB64 = localStorage.getItem(SALT_KEY);
      if (!saltB64) return { entries: [] };
      
      const salt = base64ToArrayBuffer(saltB64);
      const key = await deriveKey(masterPassword, salt);
      
      const ivBuf = base64ToArrayBuffer(dbDoc.iv);
      const dataBuf = base64ToArrayBuffer(dbDoc.data);
      const plain = await decryptData(ivBuf, dataBuf, key);
      if (plain === null) return null;  // wrong password or tampering
      return JSON.parse(plain);
    }

    // ===== Initialization =====

    document.addEventListener('DOMContentLoaded', () => {
      // DOM elements
      const loginOverlay = document.getElementById('loginOverlay');
      const createOverlay = document.getElementById('createOverlay');
      const loginPwd = document.getElementById('loginPassword');
      const loginBtn = document.getElementById('loginSubmit');
      const createPwd = document.getElementById('createPassword');
      const createConf = document.getElementById('createConfirm');
      const createBtn = document.getElementById('createSubmit');

      // Credential & UI elements
      const addBtn = document.getElementById('addBtn');
      const addBtnMobile = document.getElementById('addBtnMobile');
      const settingsBtn = document.getElementById('settingsBtn');
      const settingsOverlay = document.getElementById('settingsOverlay');
      const settingsClose = document.getElementById('settingsClose');
      const changePwBtn = document.getElementById('changePwBtn');
      const wipeBtn = document.getElementById('wipeBtn');

      const searchInput = document.getElementById('searchInput');
      const categoryFilter = document.getElementById('categoryFilter');
      const cardsContainer = document.getElementById('cardsContainer');

      const credOverlay = document.getElementById('credOverlay');
      const credModalTitle = document.getElementById('credModalTitle');
      const credForm = document.getElementById('credForm');
      const credSite = document.getElementById('credSite');
      const credUser = document.getElementById('credUser');
      const credPass = document.getElementById('credPass');
      const credCategory = document.getElementById('credCategory');
      const credCancel = document.getElementById('credCancel');
      const genPassBtn = document.getElementById('genPassBtn');

      const revealOverlay = document.getElementById('revealOverlay');
      const revealPwdInput = document.getElementById('revealPassword');
      const revealSubmit = document.getElementById('revealSubmit');

      let vault = { entries: [] };  // in-memory vault
      let currentMaster = null;
      let editId = null;           // for editing an entry
      let revealId = null;         // id of entry to reveal password

      // Helper to generate a strong random password
      function generatePassword() {
        const length = 16;
        const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+[]{}|";
        let pass = "";
        const array = crypto.getRandomValues(new Uint8Array(length));
        for (let i = 0; i < length; i++) {
          pass += chars[array[i] % chars.length];
        }
        return pass;
      }

      // ===== Authentication Flow =====

      const setupOverlay = document.getElementById('setupOverlay');
      
      async function initAuthFlow() {
        if (!loginOverlay || !createOverlay) return; // Not on index.html
        
        if (!getDBConfig()) {
          if (setupOverlay) setupOverlay.classList.remove('hidden');
          return;
        }

        try {
          const res = await dbFetch('GET', '?id=eq.master_vault&select=*');
          if (res && res.length > 0 && res[0].salt) {
            // Vault exists in cloud, sync salt to local
            localStorage.setItem(SALT_KEY, res[0].salt);
            loginOverlay.classList.remove('hidden');
          } else {
            // No vault exists globally
            createOverlay.classList.remove('hidden');
          }
        } catch (err) {
          console.error(err);
          alert('Failed to connect to database. Please check your settings.');
          if (setupOverlay) setupOverlay.classList.remove('hidden');
        }
      }

      initAuthFlow();

      // Create Master Password
      if (createBtn) {
        createBtn.addEventListener('click', async () => {
          const pwd = createPwd.value;
          const conf = createConf.value;
          if (!pwd || pwd !== conf) {
            alert('Passwords must match and not be empty.');
            return;
          }
          // Generate random salt, store it
          const salt = crypto.getRandomValues(new Uint8Array(16));
          localStorage.setItem(SALT_KEY, arrayBufferToBase64(salt));
          currentMaster = pwd;
          vault = { entries: [] };
          await saveVault(currentMaster, vault);
          createOverlay.classList.add('hidden');
          if (typeof renderEntries === 'function') renderEntries(vault.entries);
        });
      }

      // Login with Master Password
      if (loginBtn) {
        loginBtn.addEventListener('click', async () => {
          const pwd = loginPwd.value;
          if (!pwd) { alert('Enter password.'); return; }
          const loaded = await loadVault(pwd);
          if (loaded === null) {
            alert('Wrong password.');
          } else {
            currentMaster = pwd;
            vault = loaded;
            loginOverlay.classList.add('hidden');
            if (typeof renderEntries === 'function') renderEntries(vault.entries);
          }
        });
      }

      // ===== Settings Handlers =====

      // DB Config Save
      const saveDbBtn = document.getElementById('saveDbBtn');
      if (saveDbBtn) {
        // Load existing config into inputs
        const bgConfig = getDBConfig();
        if (bgConfig) {
          document.getElementById('dbUrl').value = bgConfig.url || '';
          document.getElementById('dbApiKey').value = bgConfig.apiKey || '';
          document.getElementById('dbCollection').value = bgConfig.collection || '';
        }

        saveDbBtn.addEventListener('click', () => {
          const config = {
            url: document.getElementById('dbUrl').value.trim(),
            apiKey: document.getElementById('dbApiKey').value.trim(),
            collection: document.getElementById('dbCollection').value.trim() || 'vault'
          };
          
          if (!config.url || !config.apiKey || !config.collection) {
            alert('Please fill out all Supabase fields.');
            return;
          }
          
          // Clean URL (remove trailing slashes)
          if (config.url.endsWith('/')) {
            config.url = config.url.slice(0, -1);
          }

          localStorage.setItem(DB_CONFIG_KEY, JSON.stringify(config));
          showToast('Supabase Config Saved!');
        });
      }

      // Open Settings
      if (settingsBtn) {
        settingsBtn.addEventListener('click', () => {
          if (settingsOverlay) settingsOverlay.classList.remove('hidden');
        });
      }
      if (settingsClose) {
        settingsClose.addEventListener('click', () => {
          if (settingsOverlay) settingsOverlay.classList.add('hidden');
        });
      }

      // Change Master Password
      if (changePwBtn) {
        changePwBtn.addEventListener('click', async () => {
          const current = document.getElementById('currentPw').value;
          const newP = document.getElementById('newPw').value;
          const conf = document.getElementById('confirmPw').value;
          if (!current || !newP || newP !== conf) {
            alert('Check inputs.');
            return;
          }
          // Verify current password
          const testVault = await loadVault(current);
          if (testVault === null) {
            alert('Current password is incorrect.');
            return;
          }
          // Re-encrypt vault with new password and new salt
          const newSalt = crypto.getRandomValues(new Uint8Array(16));
          localStorage.setItem(SALT_KEY, arrayBufferToBase64(newSalt));
          currentMaster = newP;
          await saveVault(currentMaster, testVault);  // re-save vault under new key
          showToast('Master password changed.');
          if (settingsOverlay) settingsOverlay.classList.add('hidden');
          setTimeout(() => window.location.href = 'index.html', 1000);
        });
      }

      // Wipe All Data
      if (wipeBtn) {
        wipeBtn.addEventListener('click', async () => {
          if (confirm('This will delete ALL data in the database and locally. Are you sure?')) {
            try {
              if (getDBConfig()) {
                await dbFetch('DELETE', '?id=eq.master_vault');
              }
            } catch(e) {
              console.error("Failed to delete remote vault:", e);
            }
            localStorage.removeItem(SALT_KEY);
            localStorage.removeItem(VAULT_KEY);
            localStorage.removeItem(DB_CONFIG_KEY);
            window.location.href = 'index.html'; // restart flow
          }
        });
      }

      // ===== Search & Filter =====

      function applyFilters() {
        if (!searchInput || !categoryFilter) return;
        const query = searchInput.value.toLowerCase();
        const cat = categoryFilter.value;
        const filtered = vault.entries.filter(e => {
          const matchSearch = e.site.toLowerCase().includes(query) ||
                              e.username.toLowerCase().includes(query);
          const matchCat = !cat || e.category === cat;
          return matchSearch && matchCat;
        });
        renderEntries(filtered);
      }
      if (searchInput) searchInput.addEventListener('input', applyFilters);
      if (categoryFilter) categoryFilter.addEventListener('change', applyFilters);

      // ===== Credential Modal Handlers =====

      // Add Credential Button
      function openAddModal() {
        editId = null;
        credModalTitle.textContent = 'Add New Credential';
        credSite.value = ''; credUser.value = ''; credPass.value = ''; credCategory.value = '';
        credOverlay.classList.remove('hidden');
      }
      
      if (addBtn) addBtn.addEventListener('click', openAddModal);
      if (addBtnMobile) addBtnMobile.addEventListener('click', openAddModal);

      if (credCancel) {
        credCancel.addEventListener('click', () => {
          credOverlay.classList.add('hidden');
        });
      }
      // Generate random password
      if (genPassBtn) {
        genPassBtn.addEventListener('click', () => {
          credPass.value = generatePassword();
        });
      }

      // Save Credential (Add or Edit)
      if (credForm) {
        credForm.addEventListener('submit', async (e) => {
          e.preventDefault();
          const site = credSite.value.trim(), user = credUser.value.trim();
          const pass = credPass.value.trim(), cat = credCategory.value.trim();
          if (!site || !user || !pass) { alert('Fill all fields.'); return; }
          if (editId !== null) {
            // Edit existing
            const entry = vault.entries.find(x => x.id === editId);
            entry.site = site; entry.username = user; entry.password = pass; entry.category = cat;
          } else {
            // New entry
            vault.entries.push({
              id: Date.now(),
              site, username: user, password: pass, category: cat
            });
          }
          await saveVault(currentMaster, vault);
          renderEntries(vault.entries);
          credOverlay.classList.add('hidden');
          showToast('Credential saved!');
        });
      }

      // ===== Reveal Password Modal =====
      if (revealSubmit) {
        revealSubmit.addEventListener('click', async () => {
          const pwd = revealPwdInput.value;
          const loaded = await loadVault(pwd);
          if (loaded === null) {
            alert('Wrong password.');
            return;
          }
          if (revealId !== null) {
            // Find element and reveal
            const card = document.querySelector(`.card[data-id='${revealId}']`);
            const entry = vault.entries.find(x => x.id === revealId);
            if (card && entry) {
              card.querySelector('.password-text').textContent = entry.password;
            }
          }
          revealOverlay.classList.add('hidden');
        });
      }

      // ===== Rendering Cards =====

      function populateCategories() {
        if (!categoryFilter) return;
        const cats = [...new Set(vault.entries.map(e => e.category).filter(c => c))];
        categoryFilter.innerHTML = '<option value="">All Categories</option>';
        cats.forEach(c => {
          const opt = document.createElement('option');
          opt.value = c; opt.textContent = c;
          categoryFilter.appendChild(opt);
        });
      }

      function renderEntries(list) {
        if (!cardsContainer) return;
        // Sort or leave as is
        cardsContainer.innerHTML = '';
        list.forEach(entry => {
          const card = document.createElement('div');
          card.className = 'card bg-gray-800 p-4 rounded-lg shadow hover:shadow-lg transition';
          card.setAttribute('data-id', entry.id);

          // Card content
          card.innerHTML = `
            <h3 class="text-xl font-semibold">${entry.site}</h3>
            <p class="mt-2 text-gray-300"><strong>Username:</strong> <span>${entry.username}</span></p>
            <p class="mt-1 text-gray-300"><strong>Password:</strong> 
              <span class="password-text">••••••••</span>
            </p>
            <div class="mt-4 flex space-x-2">
              <button class="copy-user p-2 bg-gray-700 hover:bg-gray-600 rounded" title="Copy Username">📋</button>
              <button class="copy-pass p-2 bg-gray-700 hover:bg-gray-600 rounded" title="Copy Password">📋</button>
              <button class="reveal-pass p-2 bg-gray-700 hover:bg-gray-600 rounded" title="Reveal Password">👁️</button>
              <button class="edit-entry p-2 bg-gray-700 hover:bg-gray-600 rounded" title="Edit">✏️</button>
              <button class="delete-entry p-2 bg-red-600 hover:bg-red-500 rounded text-white" title="Delete">🗑️</button>
            </div>`;
          cardsContainer.appendChild(card);

          // Event listeners for card buttons
          card.querySelector('.copy-user').addEventListener('click', () => {
            navigator.clipboard.writeText(entry.username);
            showToast('Username copied!');
          });
          card.querySelector('.copy-pass').addEventListener('click', () => {
            navigator.clipboard.writeText(entry.password);
            showToast('Password copied!');
          });
          card.querySelector('.reveal-pass').addEventListener('click', () => {
            // Prompt for master password again
            revealId = entry.id;
            revealPwdInput.value = '';
            revealOverlay.classList.remove('hidden');
          });
          card.querySelector('.edit-entry').addEventListener('click', () => {
            editId = entry.id;
            credModalTitle.textContent = 'Edit Credential';
            credSite.value = entry.site;
            credUser.value = entry.username;
            credPass.value = entry.password;
            credCategory.value = entry.category;
            credOverlay.classList.remove('hidden');
          });
          card.querySelector('.delete-entry').addEventListener('click', async () => {
            if (confirm('Delete this credential?')) {
              vault.entries = vault.entries.filter(x => x.id !== entry.id);
              await saveVault(currentMaster, vault);
              renderEntries(vault.entries);
              showToast('Credential deleted');
            }
          });
        });
        populateCategories();
      }
    });