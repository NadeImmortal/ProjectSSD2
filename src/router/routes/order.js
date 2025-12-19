'use strict';



var fs = require('fs')
module.exports = (app,db) => {
    //https://github.com/BRIKEV/express-jsdoc-swagger
    //Get all the beers available for ordering
    /**
     * GET /v1/order
     * @summary Use to list all available beer(Excessive Data Exposure)(PII Exposure/Oversharing)
     * @tags beer
     * @return {array<Beer>} 200 - success response - application/json
     */
    app.get('/v1/order', (req,res) =>{
        db.beer.findAll({include: "users"})
            .then(beer => {
                res.json(beer);
            });
    });
    /**
     * GET /v1/beer-pic/
     * @summary Get a picture of a beer (Path Traversal)
     * @note http://localhost:5000/v1/beer-pic/?picture=../.env
     * @param {string} picture.query.required picture identifier
     * @tags beer
     */

     app.get('/v1/beer-pic/', (req, res) => {
    // 1. Get the requested image identifier
    const requestedImage = req.query.picture;
    if (!requestedImage) {
        return res.status(400).json({ error: 'Picture parameter is required' });
    }

    const path = require('path');
    const fs = require('fs');

    // 2. Create a SAFE MAPPING of allowed images instead of using user input
    // This is the key security fix - no user input in file paths!
    const imageMap = {
        'beer1': 'beer1.jpg',
        'beer2': 'beer2.jpg', 
        'beer3': 'beer3.jpg',
        'ipa': 'ipa-beer.png',
        'stout': 'stout-beer.jpg',
        'lager': 'lager-beer.jpg',
        'ale': 'ale-beer.png'
    };

    // 3. Check if requested image exists in our mapping
    if (!imageMap[requestedImage]) {
        return res.status(400).json({ 
            error: 'Image not found in allowed list',
            allowedImages: Object.keys(imageMap)
        });
    }

    // 4. Get the safe filename from our mapping (not user input!)
    const safeFilename = imageMap[requestedImage];
    
    // 5. Define safe base directory
    const uploadsDir = path.resolve(__dirname, '../../../uploads');
    
    // 6. Construct path using ONLY the mapped filename
    const safePath = path.join(uploadsDir, safeFilename);
    
    // 7. Validate the constructed path
    const normalizedSafePath = path.normalize(safePath);
    
    // Ensure the path stays within uploads directory
    if (!normalizedSafePath.startsWith(uploadsDir)) {
        return res.status(400).json({ error: 'Invalid file path' });
    }

    // 8. Check if file exists
    if (!fs.existsSync(normalizedSafePath)) {
        return res.status(404).json({ 
            error: 'Image file not found on server',
            filename: safeFilename
        });
    }

    // 9. Read and send file
    fs.readFile(normalizedSafePath, (err, data) => {
        if (err) {
            console.error('File read error:', err);
            return res.status(500).json({ error: 'Error reading file' });
        }

        // Set content type based on file extension
        const ext = path.extname(safeFilename).toLowerCase();
        const mimeTypes = {
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg',
            '.png': 'image/png',
            '.gif': 'image/gif',
            '.webp': 'image/webp'
        };
        
        res.type(mimeTypes[ext] || 'application/octet-stream');
        res.send(data);
    });
});
        /**
     * GET /v1/search/{filter}/{query}
     * @summary Search for a specific beer (SQL Injection)
     * @description sqlmap -u 'http://localhost:5000/search/id/2*'
     * @tags beer
     * @param {string} query.path - the query to search for
     * @param {string} filter.path - the column
     * @return {array<Beer>} 200 - success response - application/json
     */

app.get('/v1/search/:filter/:query', async (req, res) => {
    try {
        const filter = req.params.filter;
        const query = req.params.query;

        // 1. Define allowed filters and their Sequelize query mappings
        const filterMap = {
            'id': { id: query },
            'name': { name: query },
            'brewery': { brewery: query },
            'style': { style: query },
            'abv': { abv: query },
            'ibu': { ibu: query },
            'color': { color: query }
        };

        // 2. Check if filter is allowed
        if (!filterMap[filter]) {
            return res.status(400).json({
                error: 'Invalid filter parameter',
                allowed: Object.keys(filterMap)
            });
        }

        // 3. Use the predefined where clause (no dynamic property assignment)
        const result = await db.beer.findAll({
            where: filterMap[filter]
        });
        
        res.status(200).json(result);
    } catch (error) {
        console.error('Database error:', error);
        res.status(500).json({
            error: 'Database query failed',
            message: process.env.NODE_ENV === 'development' ? error.message : 'Internal server error'
        });
    }
});
};