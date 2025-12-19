const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

// Rate limiting for sensitive endpoints
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 10, // Limit each IP to 10 requests per windowMs
    message: 'Too many login attempts, please try again later',
    standardHeaders: true,
    legacyHeaders: false,
});

// Security headers configuration
const securityHeaders = (app) => {
    // Configure Helmet with CSP
    app.use(helmet({
        contentSecurityPolicy: {
            directives: {
                defaultSrc: ["'self'"],
                scriptSrc: ["'self'"],
                styleSrc: ["'self'", "'unsafe-inline'"], // Allow inline styles if needed
                imgSrc: ["'self'", "data:"],
                fontSrc: ["'self'"],
                objectSrc: ["'none'"],
                frameSrc: ["'none'"],
                baseUri: ["'self'"],
                formAction: ["'self'"],
                frameAncestors: ["'none'"], // Prevent clickjacking
            },
        },
        // Remove X-Powered-By header
        hidePoweredBy: true,
        // Set X-Content-Type-Options
        noSniff: true,
        // Set X-Frame-Options (for older browsers)
        frameguard: { action: 'deny' },
        // Set X-XSS-Protection
        xssFilter: true,
    }));

    // Additional custom headers
    app.use((req, res, next) => {
        // Remove X-Powered-By (redundant with helmet but extra safety)
        res.removeHeader('X-Powered-By');
        
        // Add Referrer-Policy
        res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
        
        // Add Permissions-Policy
        res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
        
        // Add Cache-Control for sensitive routes
        if (req.path.includes('/profile') || req.path.includes('/api/')) {
            res.setHeader('Cache-Control', 'no-store, max-age=0');
        }
        
        next();
    });
};

module.exports = { securityHeaders, authLimiter };