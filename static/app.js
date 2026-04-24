document.addEventListener("DOMContentLoaded", () => {
    // Tab Controller
    const tabBtns = document.querySelectorAll('.tab-btn');
    const inputCards = document.querySelectorAll('.input-card');

    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            tabBtns.forEach(b => b.classList.remove('active'));
            inputCards.forEach(c => c.classList.remove('active', 'hidden'));
            inputCards.forEach(c => c.classList.add('hidden'));
            
            btn.classList.add('active');
            document.getElementById(btn.getAttribute('data-target')).classList.remove('hidden');
        });
    });

    // Elements
    const dropZone = document.getElementById("drop-zone");
    const fileInput = document.getElementById("file-input");
    
    const urlInput = document.getElementById("url-input");
    const scanUrlBtn = document.getElementById("scan-url-btn");

    const emailInput = document.getElementById("email-input");
    const scanEmailBtn = document.getElementById("scan-email-btn");

    const tabsContainer = document.getElementById("tabs-container");
    const scanningCard = document.getElementById("scanning-card");
    const resultsCard = document.getElementById("results-card");
    const resetBtn = document.getElementById("reset-btn");

    // 1. FILE SCAN LOGIC
    dropZone.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", (e) => {
        if (e.target.files.length) executeScan('/scan/', getFormData(e.target.files[0]));
    });

    ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(eventName => {
        dropZone.addEventListener(eventName, e => { e.preventDefault(); e.stopPropagation(); }, false);
    });
    ['dragenter', 'dragover'].forEach(eventName => {
        dropZone.addEventListener(eventName, () => dropZone.classList.add('dragover'), false);
    });
    ['dragleave', 'drop'].forEach(eventName => {
        dropZone.addEventListener(eventName, () => dropZone.classList.remove('dragover'), false);
    });
    dropZone.addEventListener('drop', (e) => {
        if (e.dataTransfer.files[0]) executeScan('/scan/', getFormData(e.dataTransfer.files[0]));
    }, false);

    function getFormData(file) {
        const fd = new FormData();
        fd.append('file', file);
        return { body: fd }; // method POST is default handled by executeScan
    }

    // 2. URL SCAN LOGIC
    scanUrlBtn.addEventListener("click", () => {
        const urlString = urlInput.value.trim();
        if(!urlString) return alert("Please enter a URL.");
        executeScan('/scan-url/', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ data: urlString })
        });
    });

    // 3. EMAIL SCAN LOGIC
    scanEmailBtn.addEventListener("click", () => {
        const textPayload = emailInput.value.trim();
        if(!textPayload) return alert("Please paste the email content.");
        executeScan('/scan-text/', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ data: textPayload })
        });
    });

    // CORE SCAN EXECUTOR
    async function executeScan(endpoint, fetchOptions) {
        // Switch UI to scanning mode
        inputCards.forEach(c => c.classList.add('hidden'));
        tabsContainer.classList.add('hidden');
        scanningCard.classList.remove('hidden');

        try {
            const finalOptions = { method: 'POST', ...fetchOptions };
            const response = await fetch(endpoint, finalOptions);

            if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
            
            const result = await response.json();
            setTimeout(() => displayResults(result), 1000); // Artificial smooth delay
        } catch (error) {
            console.error("Scanning Error:", error);
            alert("An error occurred trying to parse the threat vector.");
            resetUI();
        }
    }

    function displayResults(data) {
        scanningCard.classList.add('hidden');
        resultsCard.classList.remove('hidden');

        // Setup Main Verdict Banner
        const banner = document.getElementById('verdict-banner');
        const title = document.getElementById('verdict-title');
        const icon = document.getElementById('verdict-icon');

        banner.className = 'verdict-banner'; 
        
        switch (data.final_verdict.toLowerCase()) {
            case 'safe':
                banner.classList.add('verdict-safe');
                icon.className = 'fa-solid fa-shield-check';
                break;
            case 'malicious':
                banner.classList.add('verdict-malicious');
                icon.className = 'fa-solid fa-skull-crossbones';
                break;
            case 'suspicious':
                banner.classList.add('verdict-suspicious');
                icon.className = 'fa-solid fa-triangle-exclamation';
                break;
            case 'error':
            case 'incomplete':
                banner.classList.add('verdict-suspicious'); 
                icon.className = 'fa-solid fa-link-slash';
                break;
            default:
                banner.classList.add('verdict-suspicious');
                icon.className = 'fa-solid fa-circle-question';
        }
        title.textContent = data.final_verdict.toUpperCase();

        // Target Info & Explanation
        document.getElementById('hash-value').textContent = data.target || data.original_target || "Unknown Target";
        
        const explanationBox = document.getElementById('explanation-box');
        const threatExp = document.getElementById('threat-explanation');
        
        if(data.threat_explanation) {
            threatExp.textContent = data.threat_explanation;
            explanationBox.style.borderColor = (data.final_verdict === 'Safe') ? 'var(--safe)' : 'var(--malicious)';
        }

        // Update Engine Statuses
        updateEngineUI('clamav', data.scan_results.clamav);
        updateEngineUI('yara', data.scan_results.yara);
        updateEngineUI('vt', data.scan_results.virustotal);
    }

    function updateEngineUI(engineId, engineData) {
        if(!engineData) return;
        const statusEl = document.getElementById(`${engineId}-status`);
        const detailsEl = document.getElementById(`${engineId}-details`);
        
        statusEl.textContent = engineData.status;
        statusEl.className = `status status-${engineData.status.toLowerCase()}`;
        
        if (typeof engineData.details === 'object') {
            detailsEl.textContent = JSON.stringify(engineData.details, null, 2);
        } else {
            detailsEl.textContent = engineData.details || 'No additional details.';
        }
    }

    function resetUI() {
        document.querySelector('.tab-btn.active').click(); // Restore active tab
        tabsContainer.classList.remove('hidden');
        scanningCard.classList.add('hidden');
        resultsCard.classList.add('hidden');
        
        fileInput.value = '';
        urlInput.value = '';
        emailInput.value = '';
    }

    resetBtn.addEventListener("click", resetUI);

    // ═══════════════════════════════════════════
    // PARTICLE CANVAS ENGINE
    // ═══════════════════════════════════════════
    function initParticles() {
        const canvas = document.getElementById('particle-canvas');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');

        let W, H, particles = [];
        const NUM = 70;
        const MAX_DIST = 120;

        function resize() {
            W = canvas.width  = window.innerWidth;
            H = canvas.height = window.innerHeight;
        }
        window.addEventListener('resize', resize);
        resize();

        class Particle {
            constructor() { this.reset(); }
            reset() {
                this.x    = Math.random() * W;
                this.y    = Math.random() * H;
                this.vx   = (Math.random() - 0.5) * 0.5;
                this.vy   = (Math.random() - 0.5) * 0.5;
                this.r    = Math.random() * 1.2 + 0.4;
                this.life = Math.random();
                // Mix red and silver particles for web effect
                this.isRed = Math.random() > 0.4;
            }
            update() {
                this.x += this.vx;
                this.y += this.vy;
                this.life += 0.007;
                if (this.x < 0 || this.x > W) this.vx *= -1;
                if (this.y < 0 || this.y > H) this.vy *= -1;
            }
            draw() {
                const alpha = 0.3 + Math.sin(this.life) * 0.2;
                ctx.beginPath();
                ctx.arc(this.x, this.y, this.r, 0, Math.PI * 2);
                ctx.fillStyle = this.isRed
                    ? `rgba(232, 22, 43, ${alpha + 0.1})`
                    : `rgba(200, 207, 224, ${alpha * 0.7})`;
                ctx.fill();
            }
        }

        for (let i = 0; i < NUM; i++) particles.push(new Particle());

        // Mouse interaction
        let mouse = { x: W / 2, y: H / 2 };
        window.addEventListener('mousemove', e => { mouse.x = e.clientX; mouse.y = e.clientY; });

        function drawConnections() {
            for (let i = 0; i < particles.length; i++) {
                for (let j = i + 1; j < particles.length; j++) {
                    const dx = particles[i].x - particles[j].x;
                    const dy = particles[i].y - particles[j].y;
                    const d  = Math.hypot(dx, dy);
                    if (d < MAX_DIST) {
                        const opacity = (1 - d / MAX_DIST) * 0.2;
                        ctx.beginPath();
                        ctx.strokeStyle = `rgba(200, 207, 224, ${opacity})`;
                        ctx.lineWidth = 0.6;
                        ctx.moveTo(particles[i].x, particles[i].y);
                        ctx.lineTo(particles[j].x, particles[j].y);
                        ctx.stroke();
                    }
                }
                // Lines to mouse — red spider-sense
                const mdx = particles[i].x - mouse.x;
                const mdy = particles[i].y - mouse.y;
                const md  = Math.hypot(mdx, mdy);
                if (md < 160) {
                    ctx.beginPath();
                    ctx.strokeStyle = `rgba(232, 22, 43, ${(1 - md / 160) * 0.45})`;
                    ctx.lineWidth = 1;
                    ctx.moveTo(particles[i].x, particles[i].y);
                    ctx.lineTo(mouse.x, mouse.y);
                    ctx.stroke();
                }
            }
        }

        function loop() {
            ctx.clearRect(0, 0, W, H);
            particles.forEach(p => { p.update(); p.draw(); });
            drawConnections();
            requestAnimationFrame(loop);
        }
        loop();
    }

    initParticles();

    // ═══════════════════════════════════════════
    // TYPING EFFECT ON SUBTITLE
    // ═══════════════════════════════════════════
    const subtitleEl = document.querySelector('.subtitle');
    if (subtitleEl) {
        const originalText = subtitleEl.textContent;
        subtitleEl.textContent = '';
        let i = 0;
        const typeInterval = setInterval(() => {
            subtitleEl.textContent += originalText[i];
            i++;
            if (i >= originalText.length) clearInterval(typeInterval);
        }, 45);
    }

    // ═══════════════════════════════════════════
    // SMOOTH TAB TRANSITION
    // ═══════════════════════════════════════════
    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const target = document.getElementById(btn.getAttribute('data-target'));
            // Force re-trigger the cardEntrance animation
            target.style.animation = 'none';
            target.offsetHeight; // reflow trigger
            target.style.animation = '';
        });
    });
});

