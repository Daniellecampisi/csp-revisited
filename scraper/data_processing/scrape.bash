python scraper/src/main.py --init
python scrapper/src/main.py --workers 5 --orgins $(awk -F, '{print "https://" $1' /tranco/tranco20.csv})