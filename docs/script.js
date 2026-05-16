document.addEventListener('DOMContentLoaded', () => {
    const header = document.querySelector('header');
    const cursor = document.querySelector('.cursor');
    const follower = document.querySelector('.cursor-follower');
    
    // Custom Cursor Logic
    document.addEventListener('mousemove', (e) => {
        cursor.style.transform = `translate3d(${e.clientX - 10}px, ${e.clientY - 10}px, 0)`;
        follower.style.transform = `translate3d(${e.clientX - 20}px, ${e.clientY - 20}px, 0)`;
    });

    document.querySelectorAll('a, button, .btn, .faq-question').forEach(el => {
        el.addEventListener('mouseenter', () => {
            follower.style.width = '60px';
            follower.style.height = '60px';
            follower.style.transform = `translate3d(${event.clientX - 30}px, ${event.clientY - 30}px, 0)`;
        });
        el.addEventListener('mouseleave', () => {
            follower.style.width = '40px';
            follower.style.height = '40px';
        });
    });

    // Header scroll effect
    window.addEventListener('scroll', () => {
        if (window.scrollY > 50) {
            header.style.background = 'rgba(5, 5, 8, 0.95)';
        } else {
            header.style.background = 'rgba(5, 5, 8, 0.8)';
        }
    });

    // Simulation Log Generator
    const simLog = document.getElementById('sim-log');
    const ips = ['192.168.1.15', '10.0.0.42', '172.16.0.5', '192.168.0.101'];
    const msgs = [
        'Inbound TCP connection detected',
        'UDP Packet analyzed (DNS Query)',
        'Potential Port Scan detected on range [20-80]',
        'Heuristic scan: Ransomware pattern match 5%',
        'Blocked malicious domain: tracking.evil.com',
        'ICMP Echo request from unknown source'
    ];

    function addLog() {
        const time = new Date().toLocaleTimeString();
        const ip = ips[Math.floor(Math.random() * ips.length)];
        const msg = msgs[Math.floor(Math.random() * msgs.length)];
        const isThreat = msg.includes('Blocked') || msg.includes('Potential');
        
        const entry = document.createElement('div');
        entry.className = 'log-entry';
        entry.innerHTML = `
            <span class="log-time">[${time}]</span>
            <span class="log-ip">${ip}</span>
            <span class="log-msg">${msg}</span>
            ${isThreat ? '<span class="log-blocked">[BLOCKED]</span>' : ''}
        `;
        
        simLog.prepend(entry);
        if (simLog.children.length > 10) simLog.lastElementChild.remove();
    }

    setInterval(addLog, 2000);

    // FAQ Accordion
    document.querySelectorAll('.faq-question').forEach(q => {
        q.addEventListener('click', () => {
            const item = q.parentElement;
            item.classList.toggle('active');
            const icon = q.querySelector('span');
            icon.textContent = item.classList.contains('active') ? '-' : '+';
        });
    });

    // Reveal animations on scroll
    const observerOptions = { threshold: 0.1 };
    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                entry.target.style.opacity = '1';
                entry.target.style.transform = 'translateY(0)';
            }
        });
    }, observerOptions);

    document.querySelectorAll('.feature-card, .stat-card, .cta-box, .faq-item').forEach(el => {
        el.style.opacity = '0';
        el.style.transform = 'translateY(30px)';
        el.style.transition = 'all 0.6s cubic-bezier(0.4, 0, 0.2, 1)';
        observer.observe(el);
    });
});
