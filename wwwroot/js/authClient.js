window.authClient = {
    antiForgeryToken: null,

    async ensureAntiForgeryToken() {
        if (this.antiForgeryToken) return this.antiForgeryToken;

        const res = await fetch("/auth/antiforgery", {
            method: "GET",
            credentials: "same-origin"
        });

        const data = await res.json();
        this.antiForgeryToken = data.token;
        return this.antiForgeryToken;
    },

    async login(payload) {
        const token = await this.ensureAntiForgeryToken();

        const res = await fetch("/auth/login", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json",
                "X-CSRF-TOKEN": token
            },
            body: JSON.stringify(payload)
        });

        return res.status;
    },

    async logout() {
        const token = await this.ensureAntiForgeryToken();

        const res = await fetch("/auth/logout", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "X-CSRF-TOKEN": token
            }
        });

        return res.status;
    }
};