const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
const random=()=>{const b=new Uint8Array(32);crypto.getRandomValues(b);return hex(b)};
async function digest(s){return hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)))}
async function passHash(password,salt){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:new TextEncoder().encode(salt),iterations:120000,hash:"SHA-256"},key,256);return hex(bits)}
async function userFor(request,env){const token=(request.headers.get("authorization")||"").replace(/^Bearer\s+/i,"");if(!token)return null;return await env.DB.prepare("SELECT u.id,u.name,u.email,u.phone,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(await digest(token),new Date().toISOString()).first()}
const id=()=>crypto.randomUUID();
export async function onRequest({request,env}) {
 const url=new URL(request.url), path=url.pathname, method=request.method;
 if(!path.startsWith("/api/"))return new Response("Not found",{status:404});
 let body={};if(method!=="GET"&&method!=="HEAD"){try{body=await request.json()}catch{return json({error:"Invalid JSON"},400)}}
 try {
  if(method==="GET"&&path==="/api/health")return json({ok:true,service:"PRINCE STYLISH API",database:!!env.DB});
  if(method==="GET"&&path==="/api/products"){const {results}=await env.DB.prepare("SELECT id,name,category,description,price,stock,sizes,image_url FROM products WHERE active=1 AND stock>0 ORDER BY created_at DESC").all();return json({products:results})}
  if(method==="POST"&&path==="/api/auth/signup"){
   const name=String(body.name||"").trim(),email=String(body.email||"").trim().toLowerCase(),phone=String(body.phone||"").replace(/\D/g,""),password=String(body.password||"");
   if(!name||(!email&&!phone)||password.length<8)return json({error:"Name, email or phone, and password of at least 8 characters are required"},400);
   const uid=id(),salt=random().slice(0,32),hash=await passHash(password,salt);
   await env.DB.prepare("INSERT INTO users(id,name,email,phone,password_hash) VALUES(?,?,?,?,?)").bind(uid,name,email||null,phone||null,salt+":"+hash).run();
   const token=random(),expires=new Date(Date.now()+30*864e5).toISOString();await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await digest(token),uid,expires).run();
   return json({token,user:{id:uid,name,email,phone,role:"customer"}},201)
  }
  if(method==="POST"&&path==="/api/auth/login"){
   const ident=String(body.emailOrPhone||"").trim().toLowerCase(),password=String(body.password||"");const u=await env.DB.prepare("SELECT * FROM users WHERE lower(email)=? OR phone=?").bind(ident,ident.replace(/\D/g,"")).first();
   if(!u)return json({error:"Invalid login details"},401);const [salt,stored]=u.password_hash.split(":");if(await passHash(password,salt)!==stored)return json({error:"Invalid login details"},401);
   const token=random(),expires=new Date(Date.now()+30*864e5).toISOString();await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await digest(token),u.id,expires).run();
   return json({token,user:{id:u.id,name:u.name,email:u.email,phone:u.phone,role:u.role}})
  }
  const user=await userFor(request,env);
  if(method==="GET"&&path==="/api/me")return user?json({user}):json({error:"Login required"},401);
  if(method==="POST"&&path==="/api/sellers/apply"){
   if(!user)return json({error:"Login required"},401);const shop=String(body.shopName||"").trim(),contact=String(body.contactName||user.name).trim(),phone=String(body.phone||user.phone||"").replace(/\D/g,""),address=String(body.address||"").trim();
   if(!shop||!phone||!address)return json({error:"Shop name, phone and address are required"},400);
   const sid=id();await env.DB.prepare("INSERT INTO sellers(id,user_id,shop_name,contact_name,phone,address) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET shop_name=excluded.shop_name,contact_name=excluded.contact_name,phone=excluded.phone,address=excluded.address,status='pending'").bind(sid,user.id,shop,contact,phone,address).run();await env.DB.prepare("UPDATE users SET role='seller_pending' WHERE id=?").bind(user.id).run();return json({ok:true,status:"pending"})
  }
  if(method==="POST"&&path==="/api/products"){
   if(!user)return json({error:"Login required"},401);const seller=await env.DB.prepare("SELECT id,status FROM sellers WHERE user_id=?").bind(user.id).first();if(!seller||seller.status!=="approved")return json({error:"Seller application must be approved before listing products"},403);
   const name=String(body.name||"").trim(),category=String(body.category||"").trim(),price=Number(body.price),stock=Number(body.stock||0);if(!name||!category||!Number.isInteger(price)||price<1||!Number.isInteger(stock)||stock<0)return json({error:"Invalid product fields"},400);
   const pid=id();await env.DB.prepare("INSERT INTO products(id,seller_id,name,category,description,price,stock,sizes,image_url,active) VALUES(?,?,?,?,?,?,?,?,?,0)").bind(pid,seller.id,name,category,String(body.description||""),price,stock,String(body.sizes||""),String(body.imageUrl||"")).run();return json({ok:true,id:pid,status:"pending_review"},201)
  }
  if(method==="GET"&&path==="/api/wishlist"){if(!user)return json({error:"Login required"},401);const {results}=await env.DB.prepare("SELECT p.id,p.name,p.price,p.image_url FROM wishlist w JOIN products p ON p.id=w.product_id WHERE w.user_id=?").bind(user.id).all();return json({items:results})}
  if(method==="POST"&&path==="/api/wishlist/add"){if(!user)return json({error:"Login required"},401);const pid=String(body.productId||"");await env.DB.prepare("INSERT OR IGNORE INTO wishlist(user_id,product_id) SELECT ?,id FROM products WHERE id=?").bind(user.id,pid).run();return json({ok:true})}
  if(method==="GET"&&path==="/api/orders"){if(!user)return json({error:"Login required"},401);const {results}=await env.DB.prepare("SELECT id,total,status,payment_status,address,created_at FROM orders WHERE user_id=? ORDER BY created_at DESC").bind(user.id).all();return json({orders:results})}
  if(method==="POST"&&path==="/api/orders"){
   if(!user)return json({error:"Login required"},401);const address=String(body.address||"").trim(),items=Array.isArray(body.items)?body.items:[];if(!address||!items.length||items.length>30)return json({error:"Delivery address and cart items are required"},400);
   let total=0,rows=[];for(const it of items){const p=await env.DB.prepare("SELECT id,name,price,stock,active FROM products WHERE id=?").bind(String(it.productId||"")).first();const qty=Number(it.quantity||1);if(!p||!p.active||!Number.isInteger(qty)||qty<1||p.stock<qty)return json({error:"Product unavailable or insufficient stock"},409);total+=p.price*qty;rows.push({p,qty,size:String(it.size||"")})}
   const oid="PS"+Date.now().toString().slice(-8);await env.DB.prepare("INSERT INTO orders(id,user_id,total,status,payment_status,address) VALUES(?,?,?,'confirmed_cod','cod_pending',?)").bind(oid,user.id,total,address).run();
   for(const row of rows){await env.DB.prepare("INSERT INTO order_items(id,order_id,product_id,product_name,size,quantity,unit_price) VALUES(?,?,?,?,?,?,?)").bind(id(),oid,row.p.id,row.p.name,row.size,row.qty,row.p.price).run();await env.DB.prepare("UPDATE products SET stock=stock-? WHERE id=?").bind(row.qty,row.p.id).run()}
   return json({ok:true,orderId:oid,total,payment:"Cash on delivery"},201)
  }
  if(method==="GET"&&path.startsWith("/api/orders/")){if(!user)return json({error:"Login required"},401);const oid=path.split("/").pop();const order=await env.DB.prepare("SELECT id,total,status,payment_status,address,created_at FROM orders WHERE id=? AND user_id=?").bind(oid,user.id).first();if(!order)return json({error:"Order not found"},404);const {results}=await env.DB.prepare("SELECT product_name,size,quantity,unit_price FROM order_items WHERE order_id=?").bind(oid).all();return json({order,items:results})}
  if(path.startsWith("/api/admin/")){
   if(!user||!env.ADMIN_EMAIL||user.email!==String(env.ADMIN_EMAIL).toLowerCase())return json({error:"Admin access is not configured for this account"},403);
   if(method==="GET"&&path==="/api/admin/overview"){const [products,sellers,orders,users]=await Promise.all(["products","sellers","orders","users"].map(t=>env.DB.prepare("SELECT COUNT(*) AS n FROM "+t).first()));return json({products:products.n,sellers:sellers.n,orders:orders.n,customers:users.n})}
   if(method==="POST"&&path==="/api/admin/coupons"){const code=String(body.code||"").toUpperCase(),discount=Number(body.discountPercent);if(!code||!Number.isInteger(discount)||discount<1||discount>90)return json({error:"Invalid coupon"},400);await env.DB.prepare("INSERT OR REPLACE INTO coupons(code,discount_percent,active) VALUES(?,?,1)").bind(code,discount).run();return json({ok:true})}
   const approve=path.match(/^\/api\/admin\/sellers\/([^/]+)\/approve$/);if(method==="POST"&&approve){await env.DB.prepare("UPDATE sellers SET status='approved' WHERE id=?").bind(approve[1]).run();return json({ok:true})}
   return json({error:"Unknown admin endpoint"},404)
  }
  return json({error:"Not found"},404)
 } catch(e){const msg=String(e?.message||e);return json({error:msg.includes("UNIQUE constraint")?"Account already exists": "Server error"},500)}
}