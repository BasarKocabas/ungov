#!/usr/bin/env python3
# Seeds for the phase 9 fuzz targets (fuzz/seeds/<target>). Run from the repository root:
#   python3 -I scripts/fuzz-seeds.py fuzz
# Needs Pillow (image seeds). Keys 1 and 2 are the harnesses' fixed keys (fuzz/common).
import json, os, struct, io, sys
from PIL import Image
root = sys.argv[1]
def put(target, name, data):
    d = os.path.join(root, 'seeds', target); os.makedirs(d, exist_ok=True)
    if isinstance(data, str): data = data.encode()
    open(os.path.join(d, name), 'wb').write(data)
def fields(kind, content, tags, age=1):
    return struct.pack('>HB', kind, age) + (content + ''.join('\n' + '\t'.join(t) for t in tags)).encode()
H = '00'*31 + '01'
PK2 = 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'  # keys(2)
J = lambda v: json.dumps(v, separators=(',', ':'))
FF = b'\xff'
P1 = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
# relay_conn
put('relay_conn', 'nip11', b'\x00GET / HTTP/1.1\r\nHost: x.onion\r\nAccept: application/nostr+json\r\n\r\n')
put('relay_conn', 'upgrade', b'\x00GET / HTTP/1.1\r\nHost: x.onion\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n')
msgs = [J(["REQ","s",{"kinds":[1],"limit":5}]), J(["COUNT","c",{"authors":[PK2]}]), J(["CLOSE","s"]),
        J(["NEG-OPEN","n",{"kinds":[1]},"6100000200"]), J(["NEG-MSG","n","61"]), J(["NEG-CLOSE","n"]),
        J(["AUTH",{"kind":22242}]), J(["EVENT",{"id":H,"pubkey":PK2,"created_at":1,"kind":1,"tags":[],"content":"","sig":"00"*64}])]
put('relay_conn', 'session', b'\x01' + FF.join(m.encode() for m in msgs))
put('relay_conn', 'session_default', b'\x81' + FF.join(m.encode() for m in msgs))
put('relay_conn', 'note', b'\x02' + fields(1, 'hello', [['e', H], ['p', PK2], ['t', 'tag']]))
put('relay_conn', 'wrap_default', b'\x82' + fields(1059, 'x', [['p', PK2]]))
# relay_admin
put('relay_admin', 'relay', b'\x00' + '\n'.join([J({"cmd":"stats"}), J({"cmd":"ban","pubkey":PK2}), J({"cmd":"unban","pubkey":PK2}), J({"cmd":"delete","id":H}), J({"cmd":"set","key":"limits.max_subscriptions","value":10}), J({"cmd":"export"})]).encode() + b'\n')
put('relay_admin', 'blob', b'\x01' + '\n'.join([J({"cmd":"stats"}), J({"cmd":"ban","pubkey":PK2}), J({"cmd":"delete","sha256":H}), J({"cmd":"set","key":"limits.max_blob_bytes","value":1000})]).encode() + b'\n')
put('relay_admin', 'relay_set', b'\x02pow.adaptive.max_bits\n20')
put('relay_admin', 'relay_set_kind', b'\x02pow.kind.30023\n18')
put('relay_admin', 'blob_set', b'\x03rate.uploads_per_key_per_hour\n5')
# client_frames
put('client_frames', 'ok', b'\x00' + J(["OK",H,False,"pow: difficulty 3 is less than 16"]).encode())
put('client_frames', 'event', b'\x00' + J(["EVENT","s1",{"kind":1}]).encode())
put('client_frames', 'pow', b'\x01pow: difficulty 8 is less than 16')
put('client_frames', 'neg_hex', b'\x03' + b'6100000200')
put('client_frames', 'neg_raw', b'\x02' + bytes.fromhex('6100000200'))
put('client_frames', 'fetch', b'\x04' + J({"id":H,"pubkey":PK2,"created_at":1,"kind":1,"tags":[],"content":"","sig":"00"*64}).encode())
put('client_frames', 'group', b'\x05' + J({"id":H,"pubkey":PK2,"created_at":1,"kind":445,"tags":[["h","01"*32]],"content":"","sig":"00"*64}).encode())
# ingest
put('ingest', 'raw', b'\x00' + J({"id":H,"pubkey":PK2,"created_at":1,"kind":1,"tags":[],"content":"","sig":"00"*64}).encode())
put('ingest', 'profile', b'\x01' + fields(0, J({"name":"a","about":"b","picture":"http://"+"a"*56+".onion/x.png"}).replace('\n','\\n'), []))
put('ingest', 'note', b'\x01' + fields(1, 'hi', [['e', H, '', 'root'], ['p', PK2]]))
put('ingest', 'reaction', b'\x01' + fields(7, '+', [['e', H], ['p', PK2]]))
put('ingest', 'delete', b'\x01' + fields(5, '', [['e', H]]))
put('ingest', 'community', b'\x01' + fields(34550, '', [['d', 'c1'], ['name', 'C'], ['p', PK2, '', 'moderator']]))
put('ingest', 'comment', b'\x01' + fields(1111, 'c', [['A', '34550:' + PK2 + ':c1'], ['K', '34550'], ['a', '34550:' + PK2 + ':c1'], ['k', '34550'], ['P', PK2], ['p', PK2]]))
put('ingest', 'report', b'\x01' + fields(1984, '', [['e', H, 'spam'], ['p', PK2]]))
put('ingest', 'servers', b'\x01' + fields(10063, '', [['server', 'http://' + 'a'*56 + '.onion/']]))
put('ingest', 'dm', b'\x02' + fields(14, 'hello', [['p', '' + P1 + '']]))
put('ingest', 'seal_raw', b'\x04' + J({"kind":14,"content":"x","tags":[],"created_at":1,"pubkey":PK2}).encode())
# dm
P1 = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
put('dm', 'chat', b'\x01' + fields(14, 'hello', [['p', P1]]))
put('dm', 'file', b'\x01' + fields(15, 'http://' + 'a'*56 + '.onion/' + 'b'*64, [['p', P1], ['file-type', 'image/png'], ['encryption-algorithm', 'aes-gcm'], ['decryption-key', '00'*32], ['decryption-nonce', '00'*12], ['x', 'b'*64]]))
put('dm', 'nip44', b'\x00AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
put('dm', 'seal', b'\x03' + J({"kind":14,"content":"x","tags":[["p",P1]],"created_at":1800000000,"pubkey":PK2}).encode())
# group
put('group', 'directory', b'\x01' + J({"v":1,"channels":[{"id":"general","name":"General"},{"id":"p1","name":"Private","group":"0a"*16}]}).encode())
put('group', 'tags', b'\x02' + 'ms\t500\nh\tabc\nimeta\turl http://x.onion/a\tm image/png'.encode())
put('group', 'welcome', b'\x04' + fields(444, 'AAAA', [['e', H]]))
put('group', 'kp', b'\x05' + fields(30443, 'AAAA', [['d', 'slot'], ['mls_protocol_version', '1.0'], ['mls_ciphersuite', '0x0001'], ['encoding', 'base64']]))
put('group', 'payload', b'\x00' + J({"kind":9,"content":"hi","tags":[]}).encode())
# ipc
reqs = [{"method":"status.get"},{"method":"feed.page","params":{"limit":5}},{"method":"note.publish","params":{"identity":1,"text":"hi"}},
        {"method":"vault.unlock","params":{"passphrase":"x"}},{"method":"relay.list"},{"method":"community.get","params":{"id":"34550:"+PK2+":c1"}},
        {"method":"follow.add","params":{"identity":1,"contact":"npub1"}},{"method":"group.create","params":{"identity":1,"name":"g"}},
        {"method":"settings.set","params":{"preset":"fast"}},{"method":"media.upload_begin","params":{"identity":1,"size":10}}]
lines = '\n'.join(J(dict({"jsonrpc":"2.0","id":i+1}, **r)) for i, r in enumerate(reqs))
put('ipc', 'locked', b'\x00' + lines.encode())
put('ipc', 'unlocked', b'\x01' + lines.encode())
put('ipc_parse', 'reply_status', b'\x00\x00' + J({"jsonrpc":"2.0","id":1,"result":{"vault":"unlocked"}}).encode() + b'\n' + J({"jsonrpc":"2.0","method":"data.changed"}).encode() + b'\n')
put('ipc_parse', 'reply_error', b'\x00\x05' + J({"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad"}}).encode() + b'\n')
put('ipc_parse', 'npub', b'\x01npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m')
put('ipc_parse', 'hex', b'\x01' + PK2.encode())
put('ipc_parse', 'coord', b'\x01' + ('34550:' + PK2 + ':c1').encode())
put('ipc_parse', 'cursor', b'\x021800000000:42')
put('ipc_parse', 'ranked', b'\x023:1:1800000000:42')
put('ipc_parse', 'view', b'\x02moderated')
put('ipc_parse', 'ncryptsec', b'\x03ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p')
# config
put('config', 'relay', b'\x00' + open(os.path.join(root, '..', 'crates/ungov-relay/relay.example.toml'),'rb').read())
put('config', 'blob', b'\x01' + open(os.path.join(root, '..', 'crates/ungov-blob/blob.example.toml'),'rb').read())
put('config', 'cored', b'\x02preset = "fast"\npow_bits = 20\nretention_days = 30\nbridges = ["obfs4 192.0.2.1:443 ' + b'A'*40 + b' cert=x iat-mode=0"]\n')
put('config', 'userdirs', b'\x03XDG_DOWNLOAD_DIR="$HOME/Downloads"\nXDG_PICTURES_DIR="/abs/Pictures"\n')
put('config', 'bridge', b'\x04Bridge obfs4 192.0.2.1:443 ' + b'A'*40 + b' cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0\nsnowflake 192.0.2.3:80 ' + b'2B'*20 + b' url=https://snowflake.example/\n192.0.2.2:9001 ' + b'C'*40)
put('config', 'socks_ok', b'\x05' + bytes([5,2, 1,0, 5,0,0,1, 0,0,0,0, 0,0]))
put('config', 'socks_fail', b'\x05' + bytes([5,2, 1,0, 5,0xf2,0,1, 0,0,0,0, 0,0]))
# image
for fmt, name, mode in [('PNG','png','RGBA'),('JPEG','jpeg','RGB'),('WEBP','webp','RGB'),('GIF','gif','P')]:
    b = io.BytesIO(); Image.new(mode, (3, 2), 1 if mode=='P' else (200,10,10) if mode=='RGB' else (1,2,3,4)).save(b, fmt); put('image', name, b.getvalue())
b = io.BytesIO(); fr=[Image.new('RGBA',(2,2),(i*80,0,0,255)) for i in range(3)]; fr[0].save(b,'PNG',save_all=True,append_images=fr[1:]); put('image','apng',b.getvalue())
b = io.BytesIO(); fr[0].convert('RGB').save(b,'WEBP',save_all=True,append_images=[f.convert('RGB') for f in fr[1:]]); put('image','awebp',b.getvalue())
print('ok')
