/**
 * Secure File Sharing System - Main Client-Side JavaScript
 * - No emoji
 * - No pill buttons
 * - Professional feedback
 */

document.addEventListener('DOMContentLoaded', () => {
    // 1. File Upload Dropzone Handling
    const dropzone = document.getElementById('file-dropzone');
    const fileInput = document.getElementById('file-upload-input');
    const fileSelectedInfo = document.getElementById('file-selected-info');
    const fileNameSpan = document.getElementById('selected-file-name');
    const fileSizeSpan = document.getElementById('selected-file-size');

    if (dropzone && fileInput) {
        dropzone.addEventListener('click', () => {
            fileInput.click();
        });

        ['dragenter', 'dragover'].forEach(eventName => {
            dropzone.addEventListener(eventName, (e) => {
                e.preventDefault();
                e.stopPropagation();
                dropzone.classList.add('dragover');
            });
        });

        ['dragleave', 'drop'].forEach(eventName => {
            dropzone.addEventListener(eventName, (e) => {
                e.preventDefault();
                e.stopPropagation();
                dropzone.classList.remove('dragover');
            });
        });

        dropzone.addEventListener('drop', (e) => {
            if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                fileInput.files = e.dataTransfer.files;
                updateFileInfo(e.dataTransfer.files[0]);
            }
        });

        fileInput.addEventListener('change', (e) => {
            if (e.target.files && e.target.files.length > 0) {
                updateFileInfo(e.target.files[0]);
            }
        });

        function updateFileInfo(file) {
            if (fileSelectedInfo && fileNameSpan && fileSizeSpan) {
                fileNameSpan.textContent = file.name;
                const sizeFormatted = formatFileSize(file.size);
                fileSizeSpan.textContent = sizeFormatted;
                fileSelectedInfo.style.display = 'block';
            }
        }
    }

    // 2. Helper to format bytes
    function formatFileSize(bytes) {
        if (bytes === 0) return '0 Bytes';
        const k = 1024;
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    }

    // 3. Clipboard Copy Helper (with fallback for plain HTTP LAN origins)
    function fallbackCopy(text, buttonElement) {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.select();
        try {
            document.execCommand('copy');
            showCopyFeedback(buttonElement);
        } catch (err) {
            console.error('Fallback copy failed:', err);
        } finally {
            document.body.removeChild(textarea);
        }
    }

    window.copyToClipboard = function(text, buttonElement) {
        if (!navigator.clipboard || !window.isSecureContext) {
            fallbackCopy(text, buttonElement);
            return;
        }

        navigator.clipboard.writeText(text).then(() => {
            showCopyFeedback(buttonElement);
        }).catch(() => {
            fallbackCopy(text, buttonElement);
        });
    };

    function showCopyFeedback(button) {
        if (!button) return;
        const originalHtml = button.innerHTML;
        button.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"></polyline></svg> Copied';
        button.classList.add('btn-success');
        setTimeout(() => {
            button.innerHTML = originalHtml;
            button.classList.remove('btn-success');
        }, 2000);
    }

    // 4. Modal Open/Close System
    window.openModal = function(modalId) {
        const modal = document.getElementById(modalId);
        if (modal) {
            modal.style.display = 'flex';
        }
    };

    window.closeModal = function(modalId) {
        const modal = document.getElementById(modalId);
        if (modal) {
            modal.style.display = 'none';
        }
    };

    // Close modal on outside backdrop click or Escape key
    document.querySelectorAll('.modal-backdrop').forEach(modal => {
        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                modal.style.display = 'none';
            }
        });
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            document.querySelectorAll('.modal-backdrop').forEach(modal => {
                modal.style.display = 'none';
            });
        }
    });

    // 5. Expiry Countdown Real-time Updates
    const countdownElements = document.querySelectorAll('[data-expires-at]');
    if (countdownElements.length > 0) {
        function updateCountdowns() {
            const now = new Date().getTime();
            countdownElements.forEach(el => {
                const expiresAt = new Date(el.getAttribute('data-expires-at')).getTime();
                const diff = expiresAt - now;

                if (diff <= 0) {
                    el.textContent = 'Expired';
                    el.className = 'status-badge status-expired';
                } else {
                    const hours = Math.floor(diff / (1000 * 60 * 60));
                    const minutes = Math.floor((diff % (1000 * 60 * 60)) / (1000 * 60));
                    const seconds = Math.floor((diff % (1000 * 60)) / 1000);
                    if (hours > 0) {
                        el.textContent = `${hours}h ${minutes}m ${seconds}s`;
                    } else {
                        el.textContent = `${minutes}m ${seconds}s`;
                    }
                }
            });
        }
        updateCountdowns();
        setInterval(updateCountdowns, 1000);
    }
});
