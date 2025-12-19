'use strict';
const csrf = require('csurf');
const csrfProtection = csrf({ cookie: true });



require('dotenv').config();
const config = require('./../../config')
var jwt = require("jsonwebtoken");
const { user } = require('../../orm');
// Validate JWT secret
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
    console.error('FATAL: JWT_SECRET environment variable is not set');
    console.error('Please set JWT_SECRET in .env file');
    process.exit(1);
}
console.log('JWT_SECRET loaded:', JWT_SECRET ? 'Yes' : 'No');

module.exports = (app,db) => {

    const authenticateAndAuthorize = (req, res, next) => {
    // Check for authorization header
    if (!req.headers.authorization) {
        return res.status(401).json({ error: "Missing authorization header" });
    }

    const token = req.headers.authorization.split(' ')[1];
    if (!token) {
        return res.status(401).json({ error: "Missing token" });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
        req.user = decoded; // Attach user info to request
        next();
    } catch (error) {
        return res.status(401).json({ error: "Invalid token" });
    }
};




    //Get all users
    /**
     * GET /v1/admin/users/ 
     * @summary List all users (Unverified JWT Manipulation)(Authorization Bypass)
     * @tags admin
     * @security BearerAuth
     * @return {array<User>} 200 - success response - application/json
     */
    app.get('/v1/admin/users/', (req,res) =>{
        //console.log("auth",req.headers.authorization)
        if (req.headers.authorization){ 
        const user_object = jwt.verify(req.headers.authorization.split(' ')[1], JWT_SECRET, { 
            algorithms: ['HS256'] 
        });
        db.user.findAll({include: "beers"})
            .then((users) => {
                if (user_object.role =='admin'){
                    //console.log("fetch users")
                res.json(users);
                }       
                else{ 
                res.json({error:"Not Admin, try again"})
            }
                
                return;
            }).catch((e) =>{
                res.json({error:"error fetching users"+e})
            });
        

        }else{
            res.json({error:"missing Token in header"})
            return;
        }
        


    });
    //Get information about other users
    /**
     * GET /v1/user/{user_id}
     * @summary Get information of a specific user
     * @tags user
     * @param {integer} user_id.path.required - user id to get information
     * @return {array<User>} 200 - success response - application/json
     */
     // Get information about other users
    app.get('/v1/user/:id', authenticateAndAuthorize, (req,res) =>{
    const requestedId = req.params.id;
    const currentUser = req.user;

    // Check if current user is accessing own data or is admin
    if (currentUser.id != requestedId && currentUser.role !== 'admin') {
        return res.status(403).json({ error: "Forbidden: You can only access your own data" });
    }

    db.user.findOne({include: 'beers', where: { id: requestedId }})
        .then(user => {
            if (!user) {
                return res.status(404).json({ error: "User not found" });
            }
            res.json(user);
        })
        .catch(error => {
            res.status(500).json({ error: "Internal server error" });
        });
    });
    /**
     * DELETE /v1/user/{user_id} 
     * @summary Delete a specific user (Broken Function Level Authentication)
     * @tags user
     * @param {integer} user_id.path.required - user id to delete (Broken Function Level)
     * @return {array<User>} 200 - success response - application/json
     */
         app.delete('/v1/user/:id', authenticateAndAuthorize, (req,res) =>{
        const requestedId = req.params.id;
        const currentUser = req.user;

        // Check authorization
        if (currentUser.id != requestedId && currentUser.role !== 'admin') {
        return res.status(403).json({ error: "Forbidden: You can only delete your own account" });
        }

        db.user.destroy({where: { id: requestedId }})
        .then(() => {
            res.json({result: "deleted"});
        })
        .catch(e =>{
            res.status(500).json({error: e.message});
        });
        });
    /**
     * POST /v1/user/
     * @summary create a new user (Weak Password)(ReDos - Regular Expression Denial of Service)
     * @description   
     * @tags user
     * @param {User} request.body.required - User
     * @return {object} 200 - user response
     */

        


    app.post('/v1/user/', async (req,res) =>{
    try {
        const userEmail = req.body.email;
        const userName = req.body.name;
        const userPassword = req.body.password;
        const userAddress = req.body.address;

        // V6: Fixed email regex (no ReDoS)
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(userEmail)){
            return res.status(400).json({error:"Invalid email format"});
        }

        // V5: Strong password validation
        const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;
        if (!passwordRegex.test(userPassword)) {
            return res.status(400).json({
                error: "Password must be at least 8 characters long and contain: uppercase letter, lowercase letter, number, and special character"
            });
        }

        // Hash the password (not storing plaintext)
        const bcrypt = require('bcrypt');
        const saltRounds = 10;
        const hashedPassword = await bcrypt.hash(userPassword, saltRounds);

        // V4: Force role to 'user' - ignore any role from request
        const new_user = await db.user.create({
            name: userName,
            email: userEmail,
            role: 'user', // Always 'user' for new registrations
            address: userAddress,
            password: hashedPassword  // Store hashed password
        });

        // Don't return password in response
        const { password, ...userWithoutPassword } = new_user.toJSON();
        res.status(201).json(userWithoutPassword);
        
    } catch (error) {
        console.error('User creation error:', error);
        res.status(500).json({error: "Internal server error during user creation"});
    }
});
         /**
     * GET /v1/love/{beer_id}
     * @summary make a user love a beer(CSRF - Client Side Request Forgery GET)
     * @tags user
     * @param {integer} beer_id.path.required - Beer Id
     * @param {integer} id.query - User ID
     * @param {boolean} front.query - is it a frontend redirect ?
     * @return {object} 200 - user response
     */
          app.get('/v1/love/:beer_id', (req,res) =>{
            
            var current_user_id = req.query.id;
            var front = true;
            if (req.query.front){
                front = req.query.front
            }
            if(!req.query.id){ // if not provided take from session
                res.redirect("/?message=No Id")
                return
            }
            const beer_id = req.params.beer_id;

            db.beer.findOne({
                where:{id:beer_id}
            }).then((beer) => {
                const user = db.user.findOne(
                    {where: {id : current_user_id}},
                    {include: 'beers'}).then(current_user => {
                        if(current_user){
                        current_user.hasBeer(beer).then(result => {
                            if(!result){
                                current_user.addBeer(beer, { through: 'user_beers' })
                            }
                            if(front){
                                let love_beer_message = "You Just Loved this beer!!"
                                res.redirect("/beer?user="+ current_user_id+"&id="+beer_id+"&message="+love_beer_message)
                                return
                            }
                            res.json(current_user);
                        })
                    }
                    else{
                        res.json({error:'user Id was not found'});
                    }
                })
            })
            .catch((e)=>{
                res.json(e)
            })
        });
     /**
     * POST /v1/love/{beer_id}
     * @summary make a user love a beer(CSRF - Client Side Request Forgery POST)
     * @tags user
     * @param {integer} beer_id.path.required - Beer Id
     * @param {integer} id.query - User ID
     * @param {boolean} front.query - is it a frontend redirect ?
     * @return {object} 200 - user response
     */
         app.post('/v1/love/:beer_id', csrfProtection, (req,res) =>{
    // Get user from authenticated session or JWT
    let current_user_id;
    
    // Check for JWT first
    if(req.headers.authorization){
        try {
            const token = req.headers.authorization.split(' ')[1];
            const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
            current_user_id = decoded.id;
        } catch (error) {
            return res.status(401).json({error: "Invalid or expired token"});
        }
    } 
    // Check for session
    else if(req.session && req.session.userId){
        current_user_id = req.session.userId;
    }
    // No authentication found
    else {
        return res.status(401).json({error: "Authentication required"});
    }

    const front = req.query.front || false;
    const beer_id = req.params.beer_id;

    // Validate beer_id is a number
    if(isNaN(beer_id)) {
        return res.status(400).json({error: "Invalid beer ID"});
    }

    db.beer.findOne({
        where:{id:beer_id}
    }).then((beer) => {
        if(!beer){
            return res.status(404).json({error: 'Beer not found'});
        }
        
        return db.user.findOne({
            where: {id: current_user_id},
            include: 'beers'
        }).then(current_user => {
            if(!current_user){
                return res.status(404).json({error:'User not found'});
            }
            
            return current_user.hasBeer(beer).then(result => {
                if(!result){
                    return current_user.addBeer(beer, { through: 'user_beers' });
                }
                return Promise.resolve();
            }).then(() => {
                if(front){
                    const love_beer_message = "You Loved this beer!!";
                    return res.redirect("/beer?user="+ current_user_id + "&id=" + beer_id + "&message=" + encodeURIComponent(love_beer_message));
                }
                return res.json({ 
                    success: true, 
                    message: "Beer added to favorites",
                    user: { id: current_user.id, name: current_user.name }
                });
            });
        });
    })
    .catch((e) => {
        console.error('Error in love endpoint:', e);
        res.status(500).json({error: 'Internal server error'});
    });
});

   /**
     * LoginUserDTO for login
     * @typedef {object} LoginUserDTO
     * @property {string} email.required - email
     * @property {string} password.required - password
     */
    /**
     * POST /v1/user/token
     * @summary login endpoint to get jwt token - (Insecure JWT Implementation)
     * @tags user
     * @param {LoginUserDTO} request.body.required - user login credentials - application/json       
     * @return {string} 200 - success
     * @return {string} 404 - user not found
     * @return {string} 401 - wrong password
    */
     app.post('/v1/user/token', (req,res) =>{

        const userEmail = req.body.email;
        const userPassword = req.body.password;
        const user = db.user.findAll({
            where: {
              email: userEmail
            }}).then(user => {
                if(user.length == 0){
                    res.status(404).send({error:'User was not found'})
                return;
                }

                const md5 = require('md5')
                //compare password with and without hash
                if((user[0].password == userPassword) || (md5(user[0].password) == userPassword)){
                    //Add jwt token
                    //logge in logichere
                    const jwtTokenSecret = JWT_SECRET
                    const payload = { "id": user[0].id,"role":user[0].role }
                    var token = jwt.sign(payload, jwtTokenSecret, {
                        expiresIn: 86400, // 24 hours
                        algorithm: 'HS256'  //more secure algorithm
                      });
                    res.status(200).json({
                        jwt:token,
                        user:user,
                        
                    });
                    return;
                }
                res.status(401).json({error:'Password was not correct'})
            })
                

    });
    /**
     * LoginUserDTO for login
     * @typedef {object} LoginUserDTO
     * @property {string} email.required - email
     * @property {string} password.required - password
     */
    /**
     * POST /v1/user/login
     * @summary login page - (Session fixation)(user enumeration)(insecure password/no hashing)
     * @tags user
     * @param {LoginUserDTO} request.body.required - user login credentials - application/json       
     * @return {string} 200 - success
     * @return {string} 404 - user not found
     * @return {string} 401 - wrong password
    */
     app.post('/v1/user/login', async (req,res) =>{
    try {
        const userEmail = req.body.email;
        const userPassword = req.body.password;

        if(!userEmail || !userPassword) {
            return res.status(400).json({error: 'Email and password are required'});
        }

        // Use findOne instead of findAll to prevent timing attacks
        const user = await db.user.findOne({
            where: { email: userEmail }
        });

        // Always return the same generic error message
        const genericError = 'Invalid credentials';
        
        if(!user) {
            // Use setTimeout to prevent timing attacks that reveal user existence
            await new Promise(resolve => setTimeout(resolve, Math.random() * 100 + 100));
            return res.status(401).json({error: genericError});
        }

        const md5 = require('md5');
        let isValid = false;
        
        // Check password (handle both plaintext and md5 hashed)
        if(user.password === userPassword) {
            isValid = true;
        } else if(md5(user.password) === userPassword) {
            isValid = true;
        } else {
            // Check if it's already bcrypt hashed
            const bcrypt = require('bcrypt');
            try {
                isValid = await bcrypt.compare(userPassword, user.password);
            } catch (e) {
                // If bcrypt.compare fails, password is invalid
                isValid = false;
            }
        }

        if(!isValid) {
            await new Promise(resolve => setTimeout(resolve, Math.random() * 100 + 100));
            return res.status(401).json({error: genericError});
        }

        // Update to bcrypt if still using old hashing
        if(user.password === userPassword || md5(user.password) === userPassword) {
            const bcrypt = require('bcrypt');
            const saltRounds = 10;
            const hashedPassword = await bcrypt.hash(userPassword, saltRounds);
            await db.user.update(
                { password: hashedPassword },
                { where: { id: user.id } }
            );
        }

        // Generate JWT token
        const payload = { 
            id: user.id,
            role: user.role,
            email: user.email 
        };
        
        const token = jwt.sign(payload, JWT_SECRET, {
            expiresIn: '24h',
            algorithm: 'HS256'
        });

        res.status(200).json({
            token: token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role
            }
        });
        
    } catch (error) {
        console.error('Login error:', error);
        // Generic error to prevent information leakage
        res.status(500).json({error: 'Authentication failed'});
    }
});

    /**
     * PUT /v1/user/{user_id}
     * @summary update user - (horizontal privesc)(mass assignment/BOLA)
     * @tags user
     * @param {User} request.body.required - update credentials - application/json       
     * @param {integer} user_id.path.required
     * @return {string} 200 - success
     * @return {string} 404 - user not found
     * @return {string} 401 - wrong password
    */
     app.put('/v1/user/:id', authenticateAndAuthorize, (req,res) =>{
    const requestedId = req.params.id;
    const currentUser = req.user;

    // Authorization check
    if (currentUser.id != requestedId && currentUser.role !== 'admin') {
        return res.status(403).json({ error: "Forbidden: You can only update your own account" });
    }

    // Define allowed fields based on user role
    let allowedFields = ['name', 'email', 'address', 'profile_pic'];
    if (currentUser.role === 'admin') {
        // Only admin can update role
        allowedFields.push('role');
    }

    // Filter request body to only allowed fields
    const updateData = {};
    allowedFields.forEach(field => {
        if (req.body[field] !== undefined) {
            updateData[field] = req.body[field];
        }
    });

    // Check if there are fields to update
    if (Object.keys(updateData).length === 0) {
        return res.status(400).json({ error: "No valid fields to update" });
    }

    db.user.update(updateData, {
        where: { id: requestedId }
    })
    .then(result => {
        if (result[0] === 0) {
            return res.status(404).json({ error: "User not found" });
        }
        res.json({ message: "User updated successfully" });
    })
    .catch(error => {
        res.status(500).json({ error: "Internal server error" });
    });
    });


    /**
     * PUT /v1/admin/promote/{user_id}
     * @summary promote to admin - (vertical privesc)
     * @tags admin
     * @param {integer} user_id.path.required
     * @return {string} 200 - success
     * @return {string} 404 - user not found
     * @return {string} 401 - wrong password
    */
     app.put('/v1/admin/promote/:id', (req,res) =>{

        const userId = req.params.id;
        const user = db.user.update({role:'admin'}, {
            where: {
                id : userId
            }}
            )
        .then((user)=>{
            res.send(user)
        })

                
            
                

    });

    /**
    * POST /v1/user/{user_id}/validate-otp
    * @summary Validate One Time Password - (Broken Authorization/2FA)(Auth Credentials in URL)(lack of rate limiting)
    * @tags user
    * @param {integer} user_id.path.required
    * @param {string} seed.query - otp seed
    * @param {string} token.query.required - token to be supplied by the user and validated against the seed
    * @return {string} 200 - success
    * @return {string} 401 - invalid token
   */
    app.post('/v1/user/:id/validate-otp', (req,res) =>{

       const userId = req.params.id;
       const user = db.user.findOne({
           where: {
             id: userId
           }}).then(user => {
               if(user.length == 0){
                   res.status(404).send({error:'User was not found'})
               return;
               }
            
            const otplib = require('otplib')

            const seed = req.query.seed || 'SUPERSECUREOTP'; // user supplied seed or hard coded one
            const userToken = req.query.token;

            const GeneratedToken = otplib.authenticator.generate(seed);

            const isValid = otplib.authenticator.check(userToken, GeneratedToken);
            // or
            //const isValid = authenticator.verify({ userToken, GeneratedToken });
               if(isValid || userToken == req.session.otp){
                   const jwtTokenSecret = JWT_SECRET
                   const payload = { "id": user.id,"role":user.role }
                   var jwttoken = jwt.sign(payload, jwtTokenSecret, {
                       expiresIn: 86400, // 24 hours
                       algorithm: 'HS256'  //more secure algorithm
                     });
                   res.status(200).json({
                       jwt:jwttoken,
                       user:user,
                       
                   });
                   return;
               }
               if(req.query.seed){
                req.session.otp = GeneratedToken // add generated token to session
                req.session.save(function(err) {
                    // session saved
                  })
                res.status(401).json({error:'OTP was not correct, got:' + GeneratedToken})
                return;
               }
               res.status(401).json({error:'OTP was not correct'})
           })
               

   });

};