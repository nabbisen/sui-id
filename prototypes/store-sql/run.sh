podman exec suiid-a4-pg sh -c 'psql -U postgres -q -c "drop schema public cascade; create schema public" >/dev/null 2>&1; psql -U postgres -q -f /w/pg.sql >/w/pg.out 2>&1; psql -U postgres -q -f /w/pgs.sql > /w/pgs.out 2>&1' &
podman exec suiid-a4-my sh -c 'mariadb -uroot -px -e "drop database if exists d; create database d character set utf8mb4 collate utf8mb4_bin"; mariadb -uroot -px -f -v d < /w/my.sql > /w/my.out 2>&1; mariadb -uroot -px -f -N d < /w/mys.sql > /w/mys.out 2>&1' &
wait
