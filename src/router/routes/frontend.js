'user strcit';

const escapeHtml = (unsafe) => {
    return unsafe
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
};
module.exports = (app,db) => {
    //Front End entry page - FIXED V2
    app.get('/', (req,res) =>{
        console.log(req.session);
        
        // Remove nunjucks.renderString() - just use the message directly
        const message = req.query.message || "Please log in to continue";
        
        // Escape HTML to prevent XSS
        const safeMessage = escapeHtml(message);
        
        res.render('user.html', {message : safeMessage});
    });
    
    //Front End register page - FIXED V3
    app.get('/register', (req,res) =>{
        // Remove nunjucks.renderString() - just use the message directly
        const message = req.query.message || "Please log in to continue";
        
        // Escape HTML to prevent XSS
        const safeMessage = escapeHtml(message);
        
        res.render('user-register.html', {message : safeMessage});
    });
    //Front End route to Register
    /**
     * GET /register
     * @summary 
     * @description 
     * @tags frontend
     * @param {string} message.query - a message to present to the user
     * @param {string} email.query.required - email body parameter
     * @param {string} password.query.required - password body parameter
     * @param {string} name.query.required - name body parameter
     * @param {string} address.query.required - address body parameter
     */
     app.get('/registerform', (req,res) =>{
        
        const userEmail = req.query.email;
        const userName = req.query.name;
        const userRole = 'user'
        const userPassword = req.query.password;
        const userAddress = req.query.address
        //validate email using regular expression
        var emailExpression = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        var regex = new RegExp(emailExpression)
        console.log(userEmail)
            console.log(emailExpression.test(userEmail))
            if (!emailExpression.test(userEmail)){
                res.redirect("/register?message=Email coulden't be validated, please try again.")
                return
            }
            const md5 = require('md5')
        const new_user = db.user.create(
            {
                name:userName,
                email:userEmail,
                role:userRole,
                address:userAddress,
                password:md5(userPassword)
            }).then(new_user => {
                res.redirect('/profile?id='+new_user.id);
            }).catch(
                (e) =>
                {
                    console.log(e)
                    res.redirect('/?message=Error registering, please try again')

                }
            )
       
        
    });
    //Front End route to log in
    /**
     * GET /login
     * @summary 
     * @description 
     * @tags frontend
     * @param {string} message.query - a message to present to the user
     * @param {string} email.query.required - email body parameter
     * @param {string} password.query.required - password body parameter
     */
    //Front End route to log in
/**
 * GET /login
 * @summary 
 * @description 
 * @tags frontend
 * @param {string} message.query - a message to present to the user
 * @param {string} email.query.required - email body parameter
 * @param {string} password.query.required - password body parameter
 */
app.get('/login', async (req,res) =>{
    try {
        var userEmail = req.query.email;
        var userPassword = req.query.password;
        
        // Validate input
        if (!userEmail || !userPassword) {
            return res.redirect('/?message=Email and password are required');
        }

        const user = await db.user.findAll({
            where: { email: userEmail }
        });
        
        if(user.length == 0){
            // Use generic message to prevent user enumeration
            // Add a random delay to prevent timing attacks
            await new Promise(resolve => setTimeout(resolve, 100 + Math.random() * 100));
            return res.redirect('/?message=Invalid credentials, please try again');
        }

        let isPasswordValid = false;
        let needsPasswordUpgrade = false;

        // For existing users with plaintext passwords
        if(user[0].password === userPassword) {
            isPasswordValid = true;
            needsPasswordUpgrade = true;
        } else {
            // For users with bcrypt hashed passwords
            const bcrypt = require('bcrypt');
            try {
                isPasswordValid = await bcrypt.compare(userPassword, user[0].password);
            } catch (error) {
                // If bcrypt.compare fails (e.g., password is not a valid hash), password is invalid
                isPasswordValid = false;
            }
        }
        
        if(!isPasswordValid){
            // Add random delay to prevent timing attacks
            await new Promise(resolve => setTimeout(resolve, 100 + Math.random() * 100));
            return res.redirect('/?message=Invalid credentials, please try again');
        }

        // REGENERATE SESSION TO PREVENT SESSION FIXATION
        // This destroys the old session and creates a new one
        req.session.regenerate(async function(err) {
            if(err) {
                console.error('Session regeneration error:', err);
                return res.redirect('/?message=An error occurred during login, please try again');
            }

            // Upgrade password to bcrypt if needed
            if(needsPasswordUpgrade) {
                const bcrypt = require('bcrypt');
                const saltRounds = 10;
                const hashedPassword = await bcrypt.hash(userPassword, saltRounds);
                
                await db.user.update(
                    { password: hashedPassword },
                    { where: { id: user[0].id } }
                );
            }
            
            // Set new session data
            req.session.logged = true;
            req.session.userId = user[0].id;
            req.session.userRole = user[0].role;
            req.session.userEmail = user[0].email;
            
            // Save the new session
            req.session.save(function(saveErr) {
                if(saveErr) {
                    console.error('Session save error:', saveErr);
                    return res.redirect('/?message=An error occurred, please try again');
                }
                
                // Redirect to profile after successful login and session creation
                res.redirect('/profile?id=' + user[0].id);
            });
        });
        
    } catch (error) {
        console.error('Login error:', error);
        res.redirect('/?message=An error occurred, please try again');
    }
});
    //Front End route to profile
    /**
     * GET /profile
     * @summary 
     * @description 
     * @tags frontend
     * @param {string} message.query - a message to present to the user
     * @param {number} id.query.required - Id number of the profile holder
     * @param {string} profile_description
     */
     app.get('/profile', (req,res) =>{

        if (!req.session.logged) {
        return res.redirect("/?message=Please log in to access your profile");
    }

        if(!req.query.id){
            res.redirect("/?message=Could not Access profile please log in or register")
            return;
        }
        if (req.session.userId != req.query.id && req.session.userRole !== 'admin') {
        return res.redirect("/?message=You are not authorized to view this profile");
    }
        const user = db.user.findAll({include: // Notice `include` takes an ARRAY
            'beers',
            where: {
                id: req.query.id
            }}).then(user => {
            if(user.length == 0){
                res.redirect('/?message=User not found, please log in')
                return;
            }
            let beers = db.beer.findAll().then(beers => {

                console.log(user)
                console.log(beers)

            res.render('profile.html',
            {beers : beers, user:user[0]});        })
        
    });
});

//Front End route to profile
    /**
     * GET /beer
     * @summary 
     * @description 
     * @tags frontend
     * @param {number} id.query.required - Id number of the beer
     * @param {number} user.query.required - User id number of user viewing the page
     * @param {string} relationship - The message a user get when loving a beer (this is shown instead of the relationship)
     */
     app.get('/beer', (req,res) =>{

        if(!req.query.id){
            res.redirect("/?message=Could not Access beer please try a different beer")
            return;
        }
        const beer = db.beer.findAll({include: 
            'users',
            where: {
                id: req.query.id
            }}).then(beer => {
                if(beer.length == 0){
                    res.redirect('/?message=Beer not found, please try again')
                    return;
                }
                db.user.findOne({where:{id:req.query.user}}).then( user =>{
                    if(!user){
                        res.redirect('/?message=User not found, please try again')
                        return;
                    }
                    user.hasBeer(beer).then(result => {
                        let love_message
                        if(result){ // user loves beer
                            love_message = "You Love THIS BEER!!"
                        }
                        else
                        {//user doesn't love the beer
                            love_message = "..."
                        }
                        if(req.query.relationship){
                            love_message = req.query.relationship
                        }
                        console.log(beer)

            
                        
                    
                    });
                    res.render('beer.html',
                        {beers : beer,message:love_message, user:user[0]});     
                        
                });    
            });
    });
};